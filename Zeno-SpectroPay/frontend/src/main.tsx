import { goHome } from "./embed";
import {Archnizant} from "./Archnizant";
import { snapshotName, SynthesisPanel, BaselinePanel, RemovalPanel, createSubdomain, groupElement, removeScoped, recoverSid } from "./Evolution";
import { ZenoReference } from "./ZenoReference";
export { SynthesisPanel, BaselinePanel, createSubdomain, groupElement, removeScoped, recoverSid, mergeSids, duplicatePairs } from "./Evolution";
import { ObservationForm, ObservationRegister, newObservation, observationConfidence, observationStatus } from "./Observations";
export { ObservationForm, ObservationRegister, newObservation, observationStatus, observationCount, prepareObservation } from "./Observations";
import { ModelInspector, planInspectorFirewalk } from "./Inspector";
import type { FirewalkChoice } from "./Inspector";
export { ModelInspector, planInspectorFirewalk, inspectorFirewalks } from "./Inspector";
import { SidCopy, ScopeDetails, SidPicker, attachSid, canonicalChanged, isElement } from "./SID";
import type { SidKind, SidRecord } from "./SID";
import type { ScopeContext } from "./types";
export { SidPicker, attachSid, detachSid, sidSearch } from "./SID";
import { Walk, Manager, migrate, report, HistoryRow } from "./Firewalk";
export { WorkspaceDefine, WorkspaceSummary, emptyDefinition } from "./WorkspaceDefine";
import type { Entry } from "./types";
import { isActiveEvidence, evidenceLabel } from "./types";
import { Investigation, pages } from "./Investigation";
import {
  ArchiMateSymbol,
  ArchiMateConnection,
  ARCHIMATE_COLOURS,
} from "./ArchiMateNotation";
import { ArchiMateSymbols, ArchiMateKnowledge } from "./ArchiMateLearning";
export {
  ArchiMateSymbol,
  ArchiMateConnection,
  RELATIONSHIP_NOTATION,
  NOTATION,
} from "./ArchiMateNotation";
export { ArchiMateSymbols, ArchiMateKnowledge } from "./ArchiMateLearning";
import { domainLabel } from "./diwDomains";
import { useFittedViewport } from "./useFittedViewport";
export { fittedZoom } from "./useFittedViewport";
export { domainRepresentation, DOMAIN_PARENTS } from "./diwDomains";
import { ArchiMateReference } from "./ArchiMateReference";
export {
  ArchiMateReference,
  ReferenceDetail,
  referenceEntries,
  referenceMatches,
  entryMatches,
} from "./ArchiMateReference";
export { typeCategories, searchTypes } from "./TypePicker";
import { TypePicker } from "./TypePicker";
import { VisualDIW, representation } from "./VisualDIW";
import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import type {
  Model,
  Envelope,
  Config,
  ElementRecord,
  Relation,
  Question,
  Scope,
} from "./types";
import "./style.css";
import "./theme.css";
const uid = (p: string) =>
  p + "-" + crypto.randomUUID().replaceAll("-", "").slice(0, 12);
const copy = <T,>(v: T): T => structuredClone(v);
const icons: Record<string, string> = {
  moon: "M20.9 13.35A9 9 0 0 1 10.65 3.1a9 9 0 1 0 10.25 10.25Z",
  sun: "M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z",
  fire: "M12 3c2 5-1 5 2 8 1-1 2-2 2-3 6 7 3 13-4 13S2 15 6 10c0 3 2 3 2 3-1-4 4-6 4-10Z",
  grid: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  table: "M3 4h18v16H3zM3 9h18M9 9v11",
  layers: "m12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5",
  file: "M14 2H5v20h14V7zM14 2v6h5M8 12h8M8 16h6",
  check: "m5 12 4 4L19 6",
  plus: "M12 5v14M5 12h14",
  close: "m6 6 12 12M18 6 6 18",
  search: "M20 20l-5-5M16 10a6 6 0 1 1-12 0 6 6 0 0 1 12 0",
  link: "m10 13 4-4M8 16l-1 1a4 4 0 0 1-6-6l5-5a4 4 0 0 1 6 0M12 8l1-1a4 4 0 0 1 6 6l-5 5a4 4 0 0 1-6 0",
  arrow: "M5 12h14m-6-6 6 6-6 6",
  download: "M12 3v12m-5-5 5 5 5-5M4 17v4h16v-4",
  edit: "m16 3 5 5L9 20l-6 1 1-6z",
  clock: "M12 7v5l3 2M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0",
  question:
    "M9 8a3 3 0 1 1 5 2c-2 1-2 2-2 3M12 17h.01M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0",
  trash: "M4 7h16M9 7V3h6v4M6 7l1 14h10l1-14",
  eye: "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0",
};
function Icon({ name, size = 18 }: { name: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={icons[name] || icons.grid} />
    </svg>
  );
}
function Button({
  children,
  onClick,
  primary = false,
  disabled = false,
  className = "",
}: {
  children: React.ReactNode;
  onClick?: () => void;
  primary?: boolean;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <button
      type="button"
      className={"btn " + (primary ? "primary " : "") + className}
      onClick={onClick}
      disabled={disabled}
    >
      {children}
    </button>
  );
}
function Badge({ value }: { value: string }) {
  return (
    <span className={"badge " + value.toLowerCase().replaceAll(" ", "-")}>
      {value}
    </span>
  );
}
function Field({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}
function Modal({
  title,
  children,
  onClose,
  drawer = false,
}: {
  title: string;
  children: React.ReactNode;
  onClose: () => void;
  drawer?: boolean;
}) {
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", f);
    return () => window.removeEventListener("keydown", f);
  }, [onClose]);
  return (
    <div
      className={"modal-shade " + (drawer ? "diw-editor-shade" : "")}
      onClick={onClose}
    >
      <section
        role="dialog"
        aria-modal={!drawer}
        aria-label={title}
        className="modal"
        onClick={(e) => e.stopPropagation()}
      >
        <header>
          <div>
            <span className="eyebrow">ZENO</span>
            <h2>{title}</h2>
          </div>
          <button
            className="icon-btn"
            aria-label="Close dialog"
            onClick={onClose}
          >
            <Icon name="close" />
          </button>
        </header>
        {children}
      </section>
    </div>
  );
}
async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const r = await fetch(path, options);
  const b = await r.json();
  if (!r.ok) throw Error(b.error || "Request failed.");
  return b;
}
const pageTitles: Record<string, [string, string]> = {
  Manager: [
    "Workspaces & Focus Areas",
    "Define the scoped systems, prioritise investigation and record client authorisation. Organise each workspace into Focus Areas.",
  ],
  Journal: [
    "Firewalk Journal",
    "Review contributions by consultant, evidence and Focus Area. Begin new iterations in ACE.",
  ],
  Observations: [
    "Observations",
    "Connect a specific passage or interview statement to the model.",
  ],
  Decisions: [
    "Decision log",
    "Document the rationale, impact and supporting observations.",
  ],
  Baselines: ["Snapshots","Review immutable workspace snapshots and compare versions."],
  Synthesis: ["Synthesis","Reconcile Firewalk contributions, review observations and publish a workspace snapshot."],
  "references-archnizant": ["Archnizant Baselines","Review the four original architectural baseline perspectives and their intrinsic domain relationships."],
  "references-archnizant-editor": ["Archnizant Editor","Maintain the reference meta-model and relationship taxonomy independently of engagements."],
  "references-zeno": ["ArchiMate in ZENO","Understand architectural categories, their purpose and their value to a PQC engagement."],
  Trace: [
    "Traceability",
    "Follow a record in either direction across the engagement.",
  ],
  Stakeholders: [
    "Stakeholders",
    "Link participants to scopes, evidence and sessions.",
  ],
  overview: [
    "Engagement overview",
    "Scope a service, connect the evidence, and see the model take shape.",
  ],
  worksheet: [
    "Architectural Capture & Exploration",
    "Capture once. Explore the same model through registers and architecture views.",
  ],
  registers: [
    "Inspect the shared model",
    "Read-only table projections of the information captured in your canvases.",
  ],
  architecture: [
    "Architecture, connected.",
    "Generated from your ACE canvas records. Dragging a node changes the view layout only.",
  ],
  evidence: [
    "Evidence library",
    "Keep the source, its provenance and the questions it raises together.",
  ],
  "references-symbols": [
    "ArchiMate Symbols",
    "Element and relationship notation shared with the Architecture canvas.",
  ],
  "references-knowledge": [
    "ArchiMate Knowledge",
    "Understand the language, model structure, views and modeling decisions.",
  ],
  references: [
    "ArchiMate Elements",
    "A practical reference for choosing the right element type.",
  ],
  review: [
    "Review & open questions",
    "Make uncertainty explicit before you agree the discovery scope.",
  ],
};
export type Theme = "light" | "dark";
export function readTheme(): Theme {
  try { return typeof window !== "undefined" && window.localStorage.getItem("zeno.theme") === "dark" ? "dark" : "light"; } catch { return "light"; }
}
export function ThemeToggle({theme,onToggle}:{theme:Theme;onToggle:()=>void}) {
  const dark=theme==="dark";
  const label=dark?"Switch to light theme":"Switch to dark theme";
  return <button type="button" className="theme-toggle" aria-label={label} title={label} onClick={onToggle}><Icon name={dark?"sun":"moon"} size={17}/><span>{dark?"Light":"Dark"}</span></button>;
}
export function App({
  initialEnv = null,
  initialConfig = null,
  initialPage = "overview",
  initialTheme,
}: {
  initialEnv?: Envelope | null;
  initialConfig?: Config | null;
  initialPage?: string;
  initialTheme?: Theme;
} = {}) {
  const [theme,setTheme] = useState<Theme>(()=>initialTheme ?? readTheme());
  useEffect(()=>{
    document.documentElement.dataset.theme=theme;
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content",theme==="dark"?"#141a29":"#6638c3");
    try { window.localStorage.setItem("zeno.theme",theme); } catch { /* preference storage may be unavailable */ }
  },[theme]);
  const [byWalk, BW] = useState("");
  const [person, P] = useState(() =>
      typeof window === "undefined"
        ? ""
        : localStorage.getItem("zeno.user") || "",
    ),
    [range, R] = useState("workspace"),
    [hist, H] = useState<HistoryRow[]>([]),
    [promptId, ask] = useState(0),
    [view, V] = useState("current"),
    [picked, Pick] = useState<Entry>(),
    [past, Past] = useState<Model>();
  const pending = React.useRef<((x: any) => void) | undefined>(undefined);
  const pendingFirewalk=React.useRef<string|undefined>(undefined);
  const observationSession=React.useRef<string|undefined>(undefined);
  const [focus, focusOn] = useState("");
  const [env, setEnv] = useState<Envelope | null>(initialEnv),
    [config, setConfig] = useState<Config | null>(initialConfig),
    [page, setPage] = useState(initialPage),
    [referencesOpen, setReferencesOpen] = useState(
      initialPage.startsWith("references"),
    ),
    [scopeId, setScopeId] = useState("SC-PAYOUTS"),
    [domain, setDomain] = useState("Applications"),
    [tab, setTab] = useState("elements"),
    [search, setSearch] = useState(""),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [sourceOpen, setSourceOpen] = useState(false),
    [sourceId, setSourceId] = useState(""),
    [modal, setModal] = useState<React.ReactNode | null>(null),
    [inspectSelection, setInspect] = useState<SidRecord | null>(null),
    [observationDraft, setObservationDraft] = useState<Entry | null>(null),
    [architectureBaseline, setArchitectureBaseline] = useState<{revision:number;id:string;name:string;model:Model}|null>(null),
    [loadingBaseline,setLoadingBaseline] = useState(false);
  const mem = React.useMemo(
    () => (env ? migrate(env.model) : undefined),
    [env],
  );
  useEffect(() => {
    Promise.all([
      request<Envelope>("/api/model"),
      request<Config>("/api/config"),
    ])
      .then(([e, c]) => {
        setEnv(e);
        setConfig(c);
      })
      .catch((e) => setError(e.message));
  }, []);
  useEffect(() => {
    if (notice) {
      const t = setTimeout(() => setNotice(""), 4500);
      return () => clearTimeout(t);
    }
  }, [notice]);
  useEffect(() => {
    let live = true;
    if (env)
      request<HistoryRow[]>("/api/journal")
        .then((h) => {
          if (live) H(h);
        })
        .catch(() => setError("Could not load Firewalk history"));
    return () => {
      live = false;
    };
  }, [env]);
  useEffect(() => {
    if (!mem) return;
    const id = localStorage.getItem("zeno.last." + person);
    if (id && mem.scopes.some((s) => s.id === id)) setScopeId(id);
  }, [person, !!mem]);
  useEffect(() => {
    if (
      pending.current &&
      mem?.entries?.some(
        (x) =>
          x.kind === "Journal" &&
          x.status === "Active" &&
          (!pendingFirewalk.current||x.id===pendingFirewalk.current) &&
          x.owner === (mem.people!.includes(person) ? person : mem.people![0]) &&
          x.area === (mem.scopes.find(s=>s.id===scopeId)||mem.scopes[0]).id,
      )
    ) {
      const fn = pending.current;
      pending.current = undefined;
      pendingFirewalk.current=undefined;
      fn({ openElement, openRelation, openLink, openQuestion, openRemoval, manageGroup, moveElement, recoverRecord });
    }
  }, [env]);
  if (!env || !config)
    return (
      <div className="loading">
        <img className="zeno-logo" src="/zeno-logo.webp" alt="ZENO · Post Quantum Clarity" width="918" height="285" />
        <p>{error || "Opening your local workspace…"}</p>
        {error && <button onClick={() => location.reload()}>Retry</button>}
      </div>
    );
  const m = mem!,
    scope = m.scopes.find((s) => s.id === scopeId) || m.scopes[0],
    sid = scope.id;
  const actor = m.people!.includes(person) ? person : m.people![0],
    ws = m.workspaces!.find((w) => w.id === scope.workspace)!;
  const areas = m.scopes.filter((s) => s.workspace === ws.id),
    workspaceIds = m.scopes
      .filter((s) => s.workspace === ws.id || ws.members.includes(s.workspace!))
      .map((s) => s.id);
  const aggregate = ["registers", "architecture"].includes(page);
  const visible =
    aggregate && range !== "area"
      ? range === "all"
        ? m.scopes.map((s) => s.id)
        : workspaceIds
      : [sid];
  const architectureModel=architectureBaseline?.model||m;
  const selectedBaseline=m.entries?.find(e=>e.id===architectureBaseline?.id);
  const snapshotWorkspace=architectureModel.workspaces?.find(w=>w.id===ws.id);
  const architectureVisible=architectureBaseline
    ? architectureModel.scopes.filter(s=>selectedBaseline?.workspaceId?s.workspace===selectedBaseline.workspaceId:(range==="all"||(range==="area"?s.id===sid:s.workspace===ws.id||snapshotWorkspace?.members.includes(s.workspace!)))).map(s=>s.id)
    : visible;
  const inspectorModel=["architecture","registers"].includes(page)?architectureModel:page==="worksheet"&&view==="historical"&&past?past:m;
  const inspect=inspectSelection?(isElement(inspectSelection)?inspectorModel.elements.find(e=>e.id===inspectSelection.id):inspectorModel.relationships.find(r=>r.id===inspectSelection.id)):undefined;
  const inspectorReadOnly=(["architecture","registers"].includes(page)&&!!architectureBaseline)||(page==="worksheet"&&view!=="current");
  const include = (id: string) =>
    page !== "registers" ||
    !byWalk ||
    hist.some(
      (h) => h.session === byWalk && h.changes.some((c) => c.id === id),
    );
  const registerModel=page==="registers"?architectureModel:m;
  const registerVisible=page==="registers"?architectureVisible:visible;
  const els = registerModel.elements.filter(
      (e) => include(e.id) && e.scopeIds.some((id) => registerVisible.includes(id)),
    ),
    rels = registerModel.relationships.filter(
      (r) => include(r.id) && r.scopeIds.some((id) => registerVisible.includes(id)),
    ),
    questions = m.questions.filter((q) => q.scopeId === sid),
    source = m.evidence.find((e) => e.id === sourceId) || m.evidence.find(isActiveEvidence);
  const reset = () => {
    BW("");
    pending.current = undefined;
    pendingFirewalk.current=undefined;
    ask(0);
    V("current");
    Pick(undefined);
    Past(undefined);
    setInspect(null);
    setObservationDraft(null);
    setArchitectureBaseline(null);
  };
  const choose = (id: string) => {
    reset();
    setScopeId(id);
    localStorage.setItem("zeno.last." + person, id);
  };
  const navigate = (p: string) => {
    reset();
    setPage(p);
    if (p.startsWith("references")) setReferencesOpen(true);
    setSearch("");
    setInspect(null);
  };
  const active = m.entries?.find(
    (x) => x.kind === "Journal" && x.status === "Active" && x.owner === actor,
  );
  const here = active?.area === sid ? active : undefined;
  const focusWalk = picked || here;
  const canObserve=page==="worksheet"&&view==="current"&&!!here&&!busy;
  const captureObservation=(target?:string,existing?:Entry)=>{
    if(!canObserve){setError("Start or resume a Firewalk in this Focus Area and return to Cumulative to record observations.");return;}
    setError("");
    observationSession.current=here?.id;
    setObservationDraft(existing||newObservation(m,sid,actor,env.revision,here,target));
  };
  const touched = report(hist, focusWalk?.id || "", sid).ids;
  const ends = rels
    .filter((r) => touched.has(r.id))
    .flatMap((r) => [r.source, r.target]);
  const canvas =
    view === "historical" && past
      ? past
      : view === "isolate"
        ? {
            ...m,
            elements: els.filter(
              (e) => touched.has(e.id) || ends.includes(e.id),
            ),
            relationships: rels.filter((r) => touched.has(r.id)),
          }
        : m;
  const guard = (fn: (x: any) => void) => {
    if (view !== "current") {
      setError("Return to Cumulative to edit the current model.");
      return;
    }
    if (here) {
      fn({ openElement, openRelation, openLink, openQuestion, openRemoval, manageGroup, moveElement, recoverRecord });
      return;
    }
    if (active) {
      setError(
        "Pause or complete the active Firewalk before starting another.",
      );
      return;
    }
    pending.current = fn;
    pendingFirewalk.current=undefined;
    ask((t) => t + 1);
    setPage("worksheet");
    window.scrollTo(0, 0);
  };
  function combine(_from:ElementRecord,_to:ElementRecord){navigate("Synthesis");}
  const matches = m.elements.filter((e, i) =>
    m.elements
      .slice(i + 1)
      .some((v) => v.name.trim().toLowerCase() === e.name.trim().toLowerCase()),
  );
  const props = {
    m,
    area: scope,
    actor,
    history: hist,
    save: commit,
    rev: env.revision,
    busy,
    active,
    start: promptId,
    source: sourceOpen && source && isActiveEvidence(source) ? source.id : "",
    cancel: () => {
      pending.current = undefined;
      pendingFirewalk.current=undefined;
      ask(0);
    },
    done: (x: Entry) => {
      if (x.area !== sid) choose(x.area!);
      setPage("worksheet");
      ask(0);
      V("current");
      Pick(undefined);
      Past(undefined);
    },
    show: async (x: Entry, mode: string) => {
      try {
        const snap =
          mode === "historical"
            ? await request<Model>("/api/snapshot/" + x.endRev)
            : undefined;
        choose(x.area!);
        setPage("worksheet");
        Past(snap);
        Pick(x);
        V(mode);
      } catch {
        setError("Snapshot unavailable");
      }
    },
  };

  const go = (id: string) => {
    focusOn(id);
    navigate("Trace");
  };
  async function commit(next: Model, summary: string, reverse = false, synthesis?:string) {
    if (busy) return false;
    if (here && active && !reverse && page === "worksheet") {
      const ids = next.evidence
        .filter((x) => isActiveEvidence(x) && active.links.includes(x.id))
        .map((x) => x.id);
      for (const o of [...next.elements, ...next.relationships])
        if (![...m.elements, ...m.relationships].some((x) => x.id === o.id))
          o.evidenceIds = [...new Set([...o.evidenceIds, ...ids])];
    }
    setBusy(true);
    setError("");
    try {
      const e = await request<Envelope>("/api/model", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: next,
          revision: env!.revision,
          summary,
          context: {
            actor,
            synthesis,
            area: sid,
            session:
              !reverse && !synthesis &&
              here &&
              ((summary.startsWith("Observation:") ? next.entries?.some(x=>x.kind==="Observations"&&x.firewalkIds?.includes(here.id)&&JSON.stringify(x)!==JSON.stringify(m.entries?.find(e=>e.id===x.id))) : ["Decisions", "review"].includes(page)) ||
                (page === "worksheet" &&
                  !summary.startsWith("Observation:") && !/scope |Evidence|Interview|ACE layout/.test(summary)) ||
                /^(Element|Relationship|Existing element|Question|Remove SID|Recover SID)/.test(
                  summary,
                )) &&
              !next.entries?.some(
                (x) => x.id === here.id && x.status !== "Active",
              )
                ? here.id
                : "",
            observation: page === "Observations" || summary.startsWith("Observation:"),
            reversal: reverse,
          },
        }),
      });
      setEnv(e);
      setNotice("Saved. Registers and views are up to date.");
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }
  const walkEvidence = () => m.evidence.filter(e=>isActiveEvidence(e)&&here?.links.includes(e.id)).map(e=>e.id);
  const captureSid = <T extends SidRecord,>(r:T,context:ScopeContext = r.scopeContext?.[sid] || {}):T =>
    attachSid(r,sid,context,here?.id || "",walkEvidence());
  const openElement = (existing?: ElementRecord, domainOverride?: string, subgroup?:string, initialType?:string) =>
    setModal(
      <ElementForm
        config={config}
        evidence={m.evidence}
        existing={existing}
        domain={domainOverride || domain}
        initialType={initialType}
        scopeId={sid}
        busy={busy}
        onReuse={!existing ? (q)=>openLink("element",q,domainOverride||domain,undefined,subgroup) : undefined}
        onRemove={
          existing
            ? () => {
                if (removeElement(existing)) setModal(null);
              }
            : undefined
        }
        onClose={() => setModal(null)}
        onSave={async (e) => {
          if (
            existing &&
            existing.scopeIds.length > 1 &&
            canonicalChanged(existing,e) &&
            !confirm(
              "This changes the canonical component across all its Focus Areas. Continue?",
            )
          )
            return;
          if (
            !existing &&
            m.elements.some(
              (x) =>
                x.name.trim().toLowerCase() === e.name.trim().toLowerCase(),
            ) &&
            !confirm(
              "A potential match exists. Cancel to compare it using Reuse, or OK to create a distinct object.",
            )
          )
            return;
          const next = copy(m);
          const context={...e.scopeContext?.[sid]};
          if(subgroup!==undefined)context.subdomainId=e.domain===(domainOverride||domain)?subgroup:"";
          if(existing&&existing.domain!==e.domain){
            if(existing.scopeIds.length>1&&Object.values(existing.scopeContext||{}).some(c=>c.subdomainId)){setError("Remove Focus Area sub-domain memberships before changing a shared canonical domain.");return;}
            context.subdomainId="";
          }
          const captured = captureSid(e,context);
          next.elements = existing
            ? next.elements.map((x) => (x.id === e.id ? captured : x))
            : [...next.elements, captured];
          if (
            await commit(
              next,
              existing
                ? "Element updated: " + e.name
                : "Element captured: " + e.name,
            )
          )
            setModal(null);
        }}
      />,
    );
  const openRelation = (
    existing?: Relation,
    endpoints?: { source: string; target: string },
  ) =>
    setModal(
      <RelationForm
        endpoints={endpoints}
        config={config}
        elements={els}
        evidence={m.evidence}
        existing={existing}
        scopeId={sid}
        onReuse={!existing ? (q)=>openLink("relationship",q,domain,endpoints) : undefined}
        onRemove={
          existing
            ? () => {
                if (removeRelation(existing)) setModal(null);
              }
            : undefined
        }
        onClose={() => setModal(null)}
        onSave={async (r) => {
          if (
            existing &&
            existing.scopeIds.length > 1 &&
            canonicalChanged(existing,r) &&
            !confirm("Update this canonical flow in every Focus Area?")
          )
            return;
          const next = copy(m);
          const captured = captureSid(r);
          next.relationships = existing
            ? next.relationships.map((x) => (x.id === r.id ? captured : x))
            : [...next.relationships, captured];
          if (await commit(next, "Relationship saved: " + r.name))
            setModal(null);
        }}
      />,
    );
  const openQuestion = (existing?: Question) =>
    setModal(
      <QuestionForm
        elements={els}
        relationships={rels}
        existing={existing}
        scopeId={sid}
        onClose={() => setModal(null)}
        onSave={async (q) => {
          const next = copy(m);
          next.questions = existing
            ? next.questions.map((x) => (x.id === q.id ? q : x))
            : [...next.questions, q];
          if (await commit(next, "Question updated: " + q.text)) setModal(null);
        }}
      />,
    );
  function openRemoval(record:SidRecord){
    if(!here){setError("Start a Firewalk before removing a record.");return;}
    setModal(<Modal drawer title="Remove architectural record" onClose={()=>setModal(null)}><RemovalPanel model={m} record={record} area={sid} busy={busy} onCancel={()=>setModal(null)} onSave={async(reason,retire)=>{
      try{const next=removeScoped(m,record.id,sid,reason,actor,here.id,retire);const ok=await commit(next,"Remove SID "+record.id+" · "+reason);if(ok){setModal(null);setInspect(null);}return ok;}catch(e){setError((e as Error).message);return false;}
    }}/></Modal>);
  }
  function removeElement(e:ElementRecord){openRemoval(e);return false;}
  function removeRelation(r:Relation){openRemoval(r);return false;}
  async function manageGroup(d:string,id?:string){
    if(!here)return;
    const group=m.subdomains?.find(g=>g.id===id);
    const name=window.prompt(group?"Rename sub-domain":"New sub-domain in "+d,group?.name||"");
    if(!name?.trim())return;
    try{
      const next=group?{...m,subdomains:m.subdomains!.map(g=>g.id===id?{...g,name:name.trim()}:g)}:createSubdomain(m,ws.id,d,name,uid("SD"));
      await commit(next,(group?"Rename":"Create")+" sub-domain: "+name);
    }catch(e){setError((e as Error).message);}
  }
  async function moveElement(id:string,d:string,g:string){
    const record=m.elements.find(e=>e.id===id);
    if(!record||!here||!record.scopeIds.includes(sid))return;
    if(record.domain!==d&&!confirm("Reclassify "+record.name+" from "+record.domain+" to "+d+"?"))return;
    try{const next=groupElement(m,record,sid,d,g,here.id);await commit({...m,elements:m.elements.map(e=>e.id===id?next:e)},"Element reclassified: "+record.id);}
    catch(e){setError((e as Error).message);}
  }
  async function recoverRecord(id:string){
    const item=m.retired?.find(r=>r.id===id);
    if(!item||!here)return;
    if(!confirm("Recover "+item.record.id+" in this Focus Area? Review its previous evidence and links."))return;
    try{await commit(recoverSid(m,item,sid,actor,here.id),"Recover SID "+item.record.id);}catch(e){setError((e as Error).message);}
  }
  async function loadBaseline(b:Entry){
    setLoadingBaseline(true);setInspect(null);BW("");
    try{const snapshot=await request<Model>("/api/snapshot/"+b.revision);setArchitectureBaseline({revision:b.revision,id:b.id,name:snapshotName(b),model:migrate(snapshot)});}
    catch{setError("Unable to load saved snapshot.");}finally{setLoadingBaseline(false);}
  }
  const openLink = (kind:SidKind="element",query="",selectedDomain=domain,endpoints?:{source:string;target:string},subgroup?:string) =>
    setModal(
      <Modal title="Insert existing SID" onClose={()=>setModal(null)}>
        <SidPicker model={m} scopeId={sid} initialKind={kind} initialSearch={query}
          onCreate={(chosen)=>chosen==="element"?openElement(undefined,selectedDomain,subgroup):openRelation(undefined,endpoints)}
          onInsert={async (record,context)=>{
            const next=copy(m);
            if(isElement(record)){
              if(record.domain!==selectedDomain&&subgroup){setError("The selected sub-domain has a different parent domain. Reclassify explicitly first.");return false;}
              next.elements=next.elements.map(e=>e.id===record.id?captureSid(e,{...context,...(subgroup!==undefined?{subdomainId:subgroup}: {})}):e);
            }else{
              next.elements=next.elements.map(e=>(e.id===record.source||e.id===record.target)&&!e.scopeIds.includes(sid)?captureSid(e,{}):e);
              next.relationships=next.relationships.map(r=>r.id===record.id?captureSid(r,context):r);
            }
            const ok=await commit(next,(isElement(record)?"Existing element linked: ":"Relationship reused: ")+record.id+" · "+record.name);
            if(ok)setModal(null);
            return ok;
          }}/>
      </Modal>
    );
  async function editInspector(record:SidRecord,selection:FirewalkChoice){
    if(busy||inspectorReadOnly||!record.scopeIds.includes(sid))return false;
    const begin=(handlers:{openElement:typeof openElement;openRelation:typeof openRelation})=>{
      if(isElement(record))handlers.openElement(record);else handlers.openRelation(record);
    };
    let planned:ReturnType<typeof planInspectorFirewalk>;
    try{planned=planInspectorFirewalk(m,sid,actor,selection,env!.revision,Date.now(),uid("FW"));}
    catch(e){setError((e as Error).message);return false;}
    if(!planned.next){
      setError("");
      if(page!=="worksheet")setPage("worksheet");
      begin({openElement,openRelation});
      return true;
    }
    if(planned.paused&&!confirm("Pause your active Firewalk “"+planned.paused.name+"” and continue with the selected Firewalk?"))return false;
    if(planned.reopened&&!confirm("Reopen this completed Firewalk? Its previous snapshots will remain unchanged."))return false;
    // Open the editor only after the chosen session is persisted in the fresh model.
    pending.current=begin;
    pendingFirewalk.current=planned.firewalk.id;
    ask(0);
    const ok=await commit(planned.next,(selection.id==="new"?"Start Firewalk: ":"Resume Firewalk: ")+planned.firewalk.name);
    if(!ok){pending.current=undefined;pendingFirewalk.current=undefined;return false;}
    if(page!=="worksheet")setPage("worksheet");
    return true;
  }
  const openScope = () =>
    setModal(
      <ScopeForm
        people={m.people!}
        onClose={() => setModal(null)}
        onSave={async (s) => {
          const next = copy(m);
          next.scopes.push({ ...s, workspace: ws.id });
          if (await commit(next, "scope created: " + s.name)) {
            choose(s.id);
            setPage("worksheet");
            setModal(null);
          }
        }}
      />,
    );
  const findings = [
    ...els
      .filter((e) => !e.owner)
      .map((e) => ({ id: e.id, text: e.name + ": owner missing" })),
    ...els
      .filter((e) => !e.evidenceIds.length)
      .map((e) => ({ id: e.id, text: e.name + ": no evidence linked" })),
    ...els
      .filter((e) => e.status === "Uncertain")
      .map((e) => ({ id: e.id, text: e.name + ": interpretation uncertain" })),
  ];
  const shared = m.elements.filter((e) => e.scopeIds.length > 1).length;
  const discovery = rels
    .filter((r) => r.protocol || r.verification || r.sourcePort || r.destinationPort)
    .map((r) => ({
      id: "DP-" + r.id,
      target: r.name || r.id,
      question:
        r.verification || "Verify the declared connection and cryptography.",
      status: "Proposed",
      method: "To be agreed",
    }));
  return (
    <div className="app" data-theme={theme}>
      <aside className="sidebar">
        <a
          className="brand"
          href="#"
          onClick={(e) => {
            e.preventDefault();
            navigate("overview");
          }}
        >
          <img className="zeno-logo" src="/zeno-logo.webp" alt="ZENO · Post Quantum Clarity" width="918" height="285" />
        </a>
        <div className="workspace-tag">
          WORKSPACE <span>LOCAL</span>
        </div>
        <nav>
          {[
            ["overview", "grid", "Overview"],
            ["Manager", "layers", "Workspaces & Focus Areas"],
            ["Stakeholders", "grid", "Stakeholders"],
            ["evidence", "file", "Evidence Library"],
            ["Journal", "table", "Firewalk Journal"],
            ["worksheet", "fire", "ACE Canvas"],
            ["Observations", "file", "Observations"],
            ["Decisions", "check", "Decisions"],
            ["Synthesis","layers","Synthesis"],
            ["registers", "table", "Registers"],
            ["architecture", "layers", "Architecture"],
            ["review", "check", "Review & questions"],
            ["Trace", "layers", "Traceability"],
            ["Baselines", "table", "Snapshots"],
          ].map(([p, i, t]) => (
            <React.Fragment key={p}>
              {["overview", "Journal", "Synthesis", "review"].includes(p) && (
                <div className="phase">
                  {
                    (
                      {
                        overview: "Prepare",
                        Journal: "Capture",
                        Synthesis: "Synthesise",
                        review: "Validate",
                      } as Record<string, string>
                    )[p]
                  }
                </div>
              )}
              <button
                className={page === p ? "active" : ""}
                onClick={() => navigate(p)}
              >
                <Icon name={i} />
                {t}
                {p === "review" &&
                  questions.some((q) => q.status === "Open") && (
                    <span className="nav-count">
                      {questions.filter((q) => q.status === "Open").length}
                    </span>
                  )}
              </button>
            </React.Fragment>
          ))}
          <div className="nav-folder">
            <button
              type="button"
              className={
                "nav-folder-toggle " +
                (page.startsWith("references") ? "folder-active" : "")
              }
              aria-expanded={referencesOpen}
              aria-controls="reference-nav-items"
              onClick={() => setReferencesOpen(!referencesOpen)}
              title="References"
            >
              <Icon name="file" />
              <span className="nav-folder-name">References</span>
              <span className="nav-folder-chevron" aria-hidden="true">
                {referencesOpen ? "⌄" : "›"}
              </span>
            </button>
            {referencesOpen && (
              <div id="reference-nav-items" className="nav-folder-items">
                <button
                  type="button"
                  className={page === "references" ? "active" : ""}
                  onClick={() => navigate("references")}
                  aria-current={page === "references" ? "page" : undefined}
                  title="ArchiMate Elements"
                >
                  <Icon name="layers" size={15} />
                  <span>ArchiMate Elements</span>
                </button>
                <button
                  type="button"
                  className={page === "references-symbols" ? "active" : ""}
                  onClick={() => navigate("references-symbols")}
                  aria-current={
                    page === "references-symbols" ? "page" : undefined
                  }
                  title="ArchiMate Symbols"
                >
                  <Icon name="grid" size={15} />
                  <span>ArchiMate Symbols</span>
                </button>
                <button
                  type="button"
                  className={page === "references-knowledge" ? "active" : ""}
                  onClick={() => navigate("references-knowledge")}
                  aria-current={
                    page === "references-knowledge" ? "page" : undefined
                  }
                  title="ArchiMate Knowledge"
                >
                  <Icon name="file" size={15} />
                  <span>ArchiMate Knowledge</span>
                </button>

                <button type="button" className={page==="references-zeno"?"active":""} onClick={()=>navigate("references-zeno")}><Icon name="table" size={15}/><span>ArchiMate in ZENO</span></button>
                <button type="button" className={page==="references-archnizant"?"active":""} onClick={()=>navigate("references-archnizant")}><Icon name="layers" size={15}/><span>Archnizant Baselines</span></button>
                <div className="arp-nav-child"><button type="button" className={page==="references-archnizant-editor"?"active":""} onClick={()=>navigate("references-archnizant-editor")}><Icon name="table" size={14}/><span>Archnizant Editor</span></button></div>
              </div>
            )}
          </div>
        </nav>
        <div className="sidebar-note">
          <Icon name="link" />
          <strong>One connected model</strong>
          <p>Your ACE canvases, registers and views stay in sync.</p>
        </div>
        <div className="sidebar-foot">
          <span className="avatar">IF</span>
          <div>
            Architecture team<small>Local prototype · v0.4</small>
          </div>
        </div>
      </aside>
      <div className="shell">
        <div className="topbar">
          <div className="breadcrumb">
            Engagement <span>/</span> <b>{m.engagement.name}</b>
          </div>
          <div className="top-actions">
            {goHome && <button type="button" className="theme-toggle" aria-label="Home" title="Choose an application" onClick={goHome}><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M3 11.5 12 4l9 7.5"/><path d="M5.5 10v10h13V10"/></svg><span>Home</span></button>}
            <ThemeToggle theme={theme} onToggle={()=>setTheme(t=>t==="dark"?"light":"dark")}/>
            <span className={"save-status " + (busy ? "saving" : "")}>
              <span />
              {busy ? "Saving…" : "Saved locally"} · rev {env.revision}
            </span>
            <select
              aria-label="Consultant"
              value={actor}
              onChange={(e) => {
                reset();
                P(e.target.value);
                localStorage.setItem("zeno.user", e.target.value);
              }}
            >
              {m.people!.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </div>
        </div>
        <main>
          <div className="page-heading">
            <div>
              {page!=="references-archnizant"&&<span className="eyebrow">
                {page.startsWith("references")
                  ? "REFERENCES / MODELING GUIDE"
                  : page === "worksheet"
                    ? "ACE / CANVAS"
                    : "ZENO / v0.4"}
              </span>}
              <h1>{pageTitles[page][0]}</h1>
              {page!=="references-archnizant"&&<p>{pageTitles[page][1]}</p>}
            </div>
            {!page.startsWith("references") && (
              <div className="heading-actions">
                <Button
                  onClick={() => {
                    setSourceOpen(true);
                    navigate("worksheet");
                  }}
                >
                  <Icon name="file" />
                  Source diagram
                </Button>
                <Button primary onClick={openScope}>
                  <Icon name="plus" />
                  New Focus Area
                </Button>
              </div>
            )}
          </div>
          {error && (
            <div role="alert" className="alert error">
              {error}
              <button onClick={() => location.reload()}>
                Reload saved model
              </button>
            </div>
          )}
          {notice && (
            <div role="status" className="toast">
              <Icon name="check" />
              {notice}
            </div>
          )}
          {!page.startsWith("references") && (
            <div className="scopebar">
              <div>
                <span className="label">WORKSPACE</span>
                <select
                  aria-label="Workspace"
                  value={ws.id}
                  onChange={(e) =>
                    choose(
                      m.scopes.find((s) => s.workspace === e.target.value)!.id,
                    )
                  }
                >
                  {m.workspaces!.map((w) => (
                    <option key={w.id} value={w.id}>
                      {w.name}
                    </option>
                  ))}
                </select>
              </div>
              {aggregate && (
                <select
                  aria-label="Display range"
                  value={range}
                  onChange={(e) => {
                    BW("");
                    R(e.target.value);
                  }}
                >
                  <option value="workspace">Whole workspace</option>
                  <option value="all">Entire engagement</option>
                  <option value="area">Focus Area</option>
                </select>
              )}
              {(!aggregate || range === "area") &&
                ![
                  "Stakeholders",
                  "evidence",
                  "Trace",
                  "Baselines",
                  "Journal",
                ].includes(page) && (
                  <>
                    <div>
                      <span className="label">FOCUS AREA</span>
                      <select
                        aria-label="Focus Area"
                        value={sid}
                        onChange={(e) => choose(e.target.value)}
                      >
                        {areas.map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.name}
                          </option>
                        ))}
                      </select>
                    </div>
                    <button
                      className="icon-btn"
                      aria-label="Edit Focus Area"
                      onClick={() =>
                        setModal(
                          <ScopeForm
                            people={m.people!}
                            existing={scope}
                            onClose={() => setModal(null)}
                            onSave={async (updated) => {
                              const next = copy(m);
                              next.scopes = next.scopes.map((s) =>
                                s.id === updated.id ? updated : s,
                              );
                              if (await commit(next, "scope updated"))
                                setModal(null);
                            }}
                          />,
                        )
                      }
                    >
                      <Icon name="edit" size={14} />
                    </button>
                    <Badge value={scope.status} />
                    <span className="scope-owner">
                      {scope.owner || "Owner not assigned"}
                    </span>
                  </>
                )}
              {["architecture","registers"].includes(page)&&architectureBaseline?(
                <a className="export-link" href={"/api/snapshot/"+architectureBaseline.revision}><Icon name="download"/>Snapshot JSON · r{architectureBaseline.revision}</a>
              ):<>
              <a
                className="export-link"
                href={
                  "/api/export/xml?areas=" +
                  encodeURIComponent(visible.join(","))
                }
              >
                <Icon name="download" />
                ArchiMate XML · {aggregate ? range : scope.name}
              </a>
              <a className="export-link" href="/api/export/json">
                <Icon name="download" />
                Model JSON
              </a></>}
            </div>
          )}
          {page==="references-zeno"&&<ZenoReference/>}
          {page==="references-archnizant"&&<Archnizant key="viewer"/>}
          {page==="references-archnizant-editor"&&<Archnizant key="editor" editor/>}
          {page === "references-symbols" && (
            <ArchiMateSymbols query={search} onQueryChange={setSearch} />
          )}
          {page === "references-knowledge" && (
            <ArchiMateKnowledge query={search} onQueryChange={setSearch} />
          )}
          {page === "references" && (
            <ArchiMateReference query={search} onQueryChange={setSearch} />
          )}
          {page === "Manager" && (
            <Manager
              m={m}
              save={commit}
              select={(id) => {
                choose(id);
                navigate("worksheet");
              }}
              activate={choose}
              trace={go}
              busy={busy}
              add={openScope}
            />
          )}
          {page === "Journal" && <Walk {...props} journal />}
          {page === "Observations" && <ObservationRegister key={ws.id} model={m} area={sid} actor={actor} revision={env.revision} busy={busy} commit={commit} go={go}/>}
          {page==="Synthesis"&&<SynthesisPanel key={ws.id+":"+actor} model={m} workspace={ws.id} actor={actor} revision={env.revision} busy={busy} save={(next,summary,syn)=>commit(next,summary,false,syn)} trace={go}/>}
          {page==="Baselines"&&<BaselinePanel key={ws.id} model={m} workspace={ws.id} load={async b=>{navigate("architecture");await loadBaseline(b);}}/>}
          {pages.includes(page) && page !== "Journal" && page !== "Observations" && page!=="Baselines" && (
            <Investigation
              key={page}
              m={m}
              page={page}
              sid={sid}
              rev={env.revision}
              commit={commit}
              focus={focus}
              go={go}
              actor={actor}
            />
          )}
          {page === "review" && (
            <section className="walk">
              <b>
                Potential duplicates across the engagement · {matches.length}
              </b>
              {matches.map((x) => (
                <p key={x.id}>
                  {x.name} ·{" "}
                  {m.elements
                    .filter(
                      (y) =>
                        y.name.trim().toLowerCase() ===
                        x.name.trim().toLowerCase(),
                    )
                    .map((y) => (
                      <React.Fragment key={y.id}>
                        <button onClick={() => go(y.id)}>
                          {y.id} · {y.environment} · {y.owner}
                        </button>
                        {y.id !== x.id && (
                          <button
                            onClick={() =>
                              y.scopeIds.length === 1 &&
                              y.scopeIds.includes(sid)
                                ? combine(y, x)
                                : combine(x, y)
                            }
                          >
                            Compare & merge
                          </button>
                        )}
                      </React.Fragment>
                    ))}
                </p>
              ))}
              {m.entries
                ?.filter(
                  (x) =>
                    x.status === "Conflicting" || x.status === "Invalidated",
                )
                .map((x) => (
                  <button key={x.id} onClick={() => go(x.id)}>
                    {x.status} · {x.name}
                  </button>
                ))}
            </section>
          )}
          {page === "overview" && (
            <>
              <div className="hero">
                <div>
                  <span className="pill">
                    <Icon name="fire" size={15} />
                    FIREWALK
                  </span>
                  <h2>{ws.name}</h2>
                  <p>{ws.boundary || ws.kind}</p>
                  <Button primary onClick={() => navigate("worksheet")}>
                    Resume · {scope.name} <Icon name="arrow" />
                  </Button>
                  <Button onClick={()=>navigate("Synthesis")}>Review synthesis</Button>
                </div>
                <div className="hero-model">
                  <span className="mini-label">RECENT FIREWALKS</span>
                  {m.entries
                    ?.filter(
                      (x) =>
                        x.kind === "Journal" &&
                        x.links.some((i) => workspaceIds.includes(i)),
                    )
                    .reverse()
                    .slice(0, 3)
                    .map((x) => (
                      <div className="mini-node" key={x.id}>
                        {x.name} · {x.status}
                      </div>
                    ))}
                  <button className="btn" onClick={() => navigate("Journal")}>
                    Open journal
                  </button>
                </div>
              </div>
              <div className="metrics">
                {[
                  [String(els.length), "Elements in scope", "grid"],
                  [String(rels.length), "Relationships & flows", "link"],
                  [
                    String(questions.filter((q) => q.status === "Open").length),
                    "Open questions",
                    "question",
                  ],
                  [
                    String(discovery.length),
                    "Proposed discovery points",
                    "eye",
                  ],
                ].map(([v, l, i]) => (
                  <div className="metric" key={l}>
                    <Icon name={i} />
                    <strong>{v}</strong>
                    <span>{l}</span>
                  </div>
                ))}
              </div>
              <div className="overview-grid">
                <section className="panel">
                  <div className="panel-title">
                    <h2>Your Focus Areas</h2>
                    <button className="text-btn" onClick={openScope}>
                      Create Focus Area
                    </button>
                  </div>
                  {areas.map((s) => (
                    <button
                      className="scope-card"
                      key={s.id}
                      onClick={() => {
                        choose(s.id);
                        navigate("worksheet");
                      }}
                    >
                      <div className="scope-icon">
                        <Icon name="fire" size={23} />
                      </div>
                      <div>
                        <strong>{s.name}</strong>
                        <small>
                          {s.owner || "Assign an owner"} ·{" "}
                          {
                            m.elements.filter((e) => e.scopeIds.includes(s.id))
                              .length
                          }{" "}
                          elements
                        </small>
                      </div>
                      <Badge value={s.status} />
                      <Icon name="arrow" />
                    </button>
                  ))}
                  <div className="hint">
                    <Icon name="link" />
                    <span>
                      {shared} shared elements across Focus Areas. Reuse an
                      existing element rather than re-entering it.
                    </span>
                  </div>
                </section>
                <section className="panel">
                  <div className="panel-title">
                    <h2>Questions to take into the room</h2>
                    <button className="text-btn" onClick={() => openQuestion()}>
                      Add question
                    </button>
                  </div>
                  {questions
                    .filter((q) => q.status === "Open")
                    .slice(0, 3)
                    .map((q) => (
                      <button
                        key={q.id}
                        className="question-card"
                        onClick={() => openQuestion(q)}
                      >
                        <Icon name="question" />
                        <div>
                          <strong>{q.text}</strong>
                          <small>{q.owner || "Unassigned"}</small>
                        </div>
                      </button>
                    ))}
                  {!questions.some((q) => q.status === "Open") && (
                    <Empty text="No open questions in this Focus Area." />
                  )}
                  <div className="hint">
                    Open questions stay visible. They are not treated as
                    confirmed architecture.
                  </div>
                </section>
              </div>
              {sid === "SC-PAYOUTS" && (
                <section className="panel source-preview">
                  <div>
                    <span className="eyebrow">STARTING EVIDENCE</span>
                    <h2>The client’s view of the estate</h2>
                    <p>
                      Use the SpectroPay architecture diagram to capture what is
                      known, what is declared and what needs a conversation.
                    </p>
                    <Button
                      onClick={() => {
                        setSourceOpen(true);
                        navigate("worksheet");
                      }}
                    >
                      Open beside canvas <Icon name="file" />
                    </Button>
                  </div>
                  <img
                    src="/spectropay-architecture.png"
                    alt="SpectroPay client architecture diagram preview"
                  />
                </section>
              )}
            </>
          )}
          {page === "worksheet" && (
            <>
              <Walk key={sid + actor} {...props} journal={false} onObservation={view==="current"?()=>captureObservation():undefined} />
              {view==="current"&&!!m.retired?.length&&<details className="panel evo-panel"><summary>Inactive SID inventory · {m.retired.filter(r=>r.state!=="Recovered").length}</summary>{m.retired.filter(r=>r.state!=="Recovered"&&m.scopes.some(s=>s.id===r.area&&s.workspace===ws.id)).map(r=><div className="evo-pair" key={r.id}><span>{r.record.name} · {r.record.id} · {r.state}{r.aliasTo?" → "+r.aliasTo:""}<small>{r.reason} · {r.walkId}</small></span>{r.state==="Retired"&&<button className="btn" disabled={busy} onClick={()=>guard(x=>x.recoverRecord(r.id))}>Recover SID</button>}<button className="text-btn" onClick={()=>go(r.id)}>Trace history</button></div>)}</details>}
              <div className="walk actions">
                <button
                  className={view === "current" ? "primary" : ""}
                  onClick={reset}
                >
                  Cumulative
                </button>
                {here && (
                  <button
                    onClick={() => {
                      Pick(here);
                      V("highlight");
                    }}
                  >
                    Highlight current
                  </button>
                )}
                {focusWalk && (
                  <button onClick={() => V("isolate")}>Isolate</button>
                )}
                <button onClick={() => navigate("Journal")}>History</button>
                {view !== "current" && (
                  <strong>
                    {view} · {focusWalk?.name} · Read only
                  </strong>
                )}
              </div>
              <div className="workflow">
                <span className="current">
                  1 <b>Capture domains</b>
                </span>
                <i />
                <span>
                  2 <b>Connect elements</b>
                </span>
                <i />
                <span>
                  3 <b>Review the model</b>
                </span>
                <button onClick={() => setSourceOpen(!sourceOpen)}>
                  <Icon name="eye" />
                  {sourceOpen ? "Hide source" : "Show source"}
                </button>
              </div>
              <div
                className={
                  "visual-worksheet-layout " + (sourceOpen ? "with-source" : "")
                }
              >
                <VisualDIW
                  model={canvas}
                  mark={
                    view === "highlight" || view === "current"
                      ? touched
                      : undefined
                  }
                  scopeId={sid}
                  busy={busy}
                  onAdd={(d,g,t) => {setDomain(d);guard(x=>x.openElement(undefined,d,g,t));}}
                  onLink={(d,g,id) => {setDomain(d);guard(x=>x.openLink("element",id||"",d,undefined,g));}}
                  types={config.types} editable={canObserve} layoutEditable={view==="current"&&!busy}
                  onReorder={(from,to)=>{
                    if(from===to)return;const list=m.elements.filter(e=>e.scopeIds.includes(sid)).sort((a,b)=>(m.layouts["ace-order:"+sid]?.[a.id]?.x??99999)-(m.layouts["ace-order:"+sid]?.[b.id]?.x??99999)).map(e=>e.id);
                    const old=list.indexOf(from),target=list.indexOf(to);if(old<0||target<0)return;list.splice(old,1);list.splice(target,0,from);const next=copy(m);next.layouts["ace-order:"+sid]=Object.fromEntries(list.map((id,i)=>[id,{x:i,y:0}]));commit(next,"ACE layout reordered");
                  }}
                  onGroup={view==="current"?(d,g)=>guard(x=>x.manageGroup(d,g)):undefined}
                  onMove={(id,d,g)=>guard(x=>x.moveElement(id,d,g))}
                  onReuseFlow={() => guard((x) => x.openLink("relationship"))}
                  onInspect={(e) => setInspect(e)}
                  onConnect={(source, target) =>
                    guard((x) => x.openRelation(undefined, { source, target }))
                  }
                  onInspectRelation={(r) => setInspect(r)}
                  onQuestion={() => guard((x) => x.openQuestion())}
                  onObservation={canObserve?()=>captureObservation():undefined}
                />
                {sourceOpen && (
                  <aside className="source-panel">
                    <div className="panel-title">
                      <h2>
                        <Icon name="file" />
                        Source evidence
                      </h2>
                      <button
                        className="icon-btn"
                        aria-label="Hide evidence"
                        onClick={() => setSourceOpen(false)}
                      >
                        <Icon name="close" />
                      </button>
                    </div>
                    <select
                      aria-label="Source document"
                      value={source?.id || ""}
                      onChange={(e) => setSourceId(e.target.value)}
                    >
                      {!source && <option value="">No active evidence</option>}
                      {m.evidence.filter((e) => isActiveEvidence(e) || e.id === source?.id).map((e) => (
                        <option key={e.id} value={e.id}>
                          {evidenceLabel(e)}
                        </option>
                      ))}
                    </select>
                    {source && (
                      <>
                        <div className="source-image">
                          {!source.url ? (
                            <span>Interview notes</span>
                          ) : source.url.endsWith(".png") ||
                            source.kind === "Diagram" ? (
                            <a
                              href={source.url}
                              target="_blank"
                              rel="noreferrer"
                            >
                              <img src={source.url} alt={source.name} />
                              <span>
                                <Icon name="eye" />
                                Open full resolution
                              </span>
                            </a>
                          ) : (
                            <a
                              href={source.url}
                              target="_blank"
                              rel="noreferrer"
                            >
                              Open document
                            </a>
                          )}
                        </div>
                        <h3>{source.name}</h3>
                        {!isActiveEvidence(source) && <p className="evidence-warning">Deprecated. Retained for historical reference.</p>}
                        <p>{source.notes || "No source notes recorded."}</p>
                        <div className="source-meta">
                          <span>
                            Source date<b>{source.date}</b>
                          </span>
                          <span>
                            Author<b>{source.author || "Not recorded"}</b>
                          </span>
                        </div>
                      </>
                    )}
                    <div className="source-callout">
                      <Icon name="question" />
                      <div>
                        <strong>Unclear in the diagram?</strong>
                        <p>
                          Record the question now. Keep the interpretation
                          provisional.
                        </p>
                        <button
                          className="text-btn"
                          onClick={() => openQuestion()}
                        >
                          Add an open question
                        </button>
                      </div>
                    </div>
                    <div className="source-foot">
                      <span className="eyebrow">CAPTURE PRINCIPLE</span>
                      <p>
                        Domain and architecture level are separate. A technology
                        entry can be contextual, logical, physical or
                        operational.
                      </p>
                    </div>
                  </aside>
                )}
              </div>
            </>
          )}
          {["registers","architecture"].includes(page)&&(              <div className="sid-baseline-bar"><label>Model source <select aria-label="Architecture source" disabled={loadingBaseline} value={architectureBaseline?.id||""} onChange={async e=>{const id=e.target.value;setInspect(null);BW("");if(!id){setArchitectureBaseline(null);return;}const b=m.entries?.find(x=>x.id===id&&x.kind==="Baselines");if(b)await loadBaseline(b);}}>
                <option value="">Current cumulative architecture</option>{(m.entries||[]).filter(x=>x.kind==="Baselines"&&(!x.workspaceId||x.workspaceId===ws.id)).map(x=><option key={x.id} value={x.id}>{snapshotName(x)} · r{x.revision} · {x.status}</option>)}
              </select></label><span>{loadingBaseline?"Loading…":architectureBaseline?"Saved snapshot · read only · "+architectureBaseline.name:"One canonical SID per component or relationship"}</span></div>
)}
          {page === "registers" && (
            <section className="panel">
              <div className="panel-title">
                <h2>One model, three perspectives</h2>
                <select
                  aria-label="Firewalk contributions"
                  disabled={!!architectureBaseline}
                  value={byWalk}
                  onChange={(e) => BW(e.target.value)}
                >
                  <option value="">All contributions</option>
                  {m.entries
                    ?.filter(
                      (x) =>
                        x.kind === "Journal" &&
                        x.links.some((i) => visible.includes(i)),
                    )
                    .map((x) => (
                      <option key={x.id} value={x.id}>
                        {x.name} · {x.owner}
                      </option>
                    ))}
                </select>
                <a
                  className="export-link"
                  href={architectureBaseline?"/api/snapshot/"+architectureBaseline.revision:
                    "/api/export/" +
                    (tab === "discovery" ? "discovery" : tab) +
                    "?areas=" +
                    encodeURIComponent(visible.join(","))
                  }
                >
                  <Icon name="download" />
                  {architectureBaseline?"Snapshot JSON":"CSV · all Firewalks"}
                </a>
              </div>
              <div className="table-toolbar">
                <div className="tabs">
                  {[
                    ["elements", "Architecture elements", els.length],
                    ["relationships", "Relationships & flows", rels.length],
                    ["discovery", "Discovery points", discovery.length],
                  ].map(([k, t, c]) => (
                    <button
                      className={tab === k ? "active" : ""}
                      key={k}
                      onClick={() => setTab(String(k))}
                    >
                      {t}
                      <span>{c}</span>
                    </button>
                  ))}
                </div>
                <div className="search">
                  <Icon name="search" />
                  <input
                    aria-label="Search registers"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search SID, name or metadata…"
                  />
                </div>
              </div>
              {tab === "elements" && (
                <ElementTable
                  elements={els.filter((e) =>
                    JSON.stringify(e)
                      .toLowerCase()
                      .includes(search.toLowerCase()),
                  )}
                  model={registerModel}
                  inspect={(e) => setInspect(e)}
                />
              )}{" "}
              {tab === "relationships" && (
                <RelationTable
                  relations={rels.filter((r) =>
                    JSON.stringify(r)
                      .toLowerCase()
                      .includes(search.toLowerCase()),
                  )}
                  model={registerModel}
                  edit={(r) => setInspect(r)}
                />
              )}{" "}
              {tab === "discovery" && (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Target flow</th>
                        <th>Question to verify</th>
                        <th>Method</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {discovery
                        .filter((d) =>
                          JSON.stringify(d)
                            .toLowerCase()
                            .includes(search.toLowerCase()),
                        )
                        .map((d) => (
                          <tr key={d.id}>
                            <td>
                              <strong>{d.target}</strong>
                              <small>{d.id}</small>
                            </td>
                            <td>{d.question}</td>
                            <td>{d.method}</td>
                            <td>
                              <Badge value={d.status} />
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                  {!discovery.length && (
                    <Empty text="Add a protocol or verification question to an ACE canvas relationship to propose a discovery point." />
                  )}
                </div>
              )}
              <div className="hint">
                These are table projections, not separate datasets. Make content
                changes through the ACE canvas. Discovery points are suggested
                verification needs, not deployed sensors.
              </div>
            </section>
          )}
          {page === "architecture" && (
            <>
              <Architecture
                key={architectureBaseline?.id||"live"}
                config={config}
                model={architectureModel}
                visible={architectureVisible}
                scopeId={range === "area" ? sid : range + ws.id}
                readOnly={!!architectureBaseline}
                onInspect={setInspect}
                onSaveLayout={async (view, positions) => {
                  if(architectureBaseline)return false;
                  const next = copy(m);
                  next.layouts[view] = { ...next.layouts[view], ...positions };
                  return await commit(next, "Architecture view layout saved");
                }}
              />
            </>
          )}
          {page === "evidence" && (
            <div className="aceSession">
              <Button
                onClick={() =>
                  setModal(
                    <EvidenceForm
                      sources={m.evidence}
                      evidence={{
                        id: uid("EV"),
                        kind: "Interview",
                        name: "",
                        url: "",
                        notes: "",
                        author: "",
                        date: new Date().toLocaleDateString("sv-SE"),
                      }}
                      onClose={() => setModal(null)}
                      onSave={async (ev) => {
                        if (
                          await commit(
                            { ...m, evidence: [...m.evidence, ev] },
                            "Interview captured",
                          )
                        )
                          setModal(null);
                      }}
                    />,
                  )
                }
              >
                + Interview notes
              </Button>{" "}
              <Button onClick={() => navigate("Trace")}>Trace evidence</Button>
            </div>
          )}
          {page === "evidence" && (
            <EvidencePage
              model={m}
              busy={busy}
              onView={(id) => {
                setSourceId(id);
                setSourceOpen(true);
                navigate("worksheet");
              }}
              onEdit={(e) =>
                setModal(
                  <EvidenceForm
                    sources={m.evidence}
                    evidence={e}
                    onClose={() => setModal(null)}
                    onSave={async (ev) => {
                      const next = copy(m);
                      next.evidence = next.evidence.map((x) =>
                        x.id === ev.id ? ev : x,
                      );
                      if (await commit(next, "Evidence metadata updated"))
                        setModal(null);
                    }}
                  />,
                )
              }
              onLifecycle={async (e) => {
                const deprecated = isActiveEvidence(e);
                if (deprecated && !confirm(
                  "Deprecate this evidence? Its file and all existing links will be retained, but it will no longer be available for new capture."
                )) return;
                const next = copy(m);
                next.evidence = next.evidence.map((x) =>
                  x.id === e.id ? { ...x, lifecycle: deprecated ? "Deprecated" : "Active" } : x,
                );
                if (await commit(next, (deprecated ? "Evidence deprecated: " : "Evidence reactivated: ") + e.name + " · " + actor)) {
                  if (deprecated && sourceId === e.id) setSourceId("");
                }
              }}
              onUpload={async (file) => {
                setBusy(true);
                setError("");
                try {
                  const base64 = await new Promise<string>(
                    (resolve, reject) => {
                      const r = new FileReader();
                      r.onload = () => resolve(String(r.result).split(",")[1]);
                      r.onerror = reject;
                      r.readAsDataURL(file);
                    },
                  );
                  setEnv(
                    await request<Envelope>("/api/evidence", {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({
                        name: file.name,
                        mime: file.type,
                        base64,
                        revision: env.revision,
                      }),
                    }),
                  );
                  setNotice(
                    "Evidence attached. Link it to your ACE canvas entries.",
                  );
                } catch (e) {
                  setError((e as Error).message);
                } finally {
                  setBusy(false);
                }
              }}
            />
          )}
          {page === "review" && (
            <>
              <div className="review-grid">
                <section className="panel">
                  <div className="panel-title">
                    <h2>Open questions</h2>
                    <Button onClick={() => openQuestion()}>
                      <Icon name="plus" />
                      Add question
                    </Button>
                  </div>
                  {questions.map((q) => (
                    <button
                      className="question-card"
                      key={q.id}
                      onClick={() => openQuestion(q)}
                    >
                      <Icon
                        name={q.status === "Resolved" ? "check" : "question"}
                      />
                      <div>
                        <strong>{q.text}</strong>
                        <small>
                          {q.owner || "Unassigned"}
                          {q.targetId
                            ? " · " +
                              (m.elements.find((e) => e.id === q.targetId)
                                ?.name ||
                                m.relationships.find((r) => r.id === q.targetId)
                                  ?.name ||
                                q.targetId)
                            : ""}
                        </small>
                        {q.resolution && <p>{q.resolution}</p>}
                      </div>
                      <Badge value={q.status} />
                    </button>
                  ))}
                  {!questions.length && (
                    <Empty text="Capture the questions you need stakeholders or discovery to answer." />
                  )}
                </section>
                <section className="panel">
                  <div className="panel-title">
                    <h2>Model completeness</h2>
                    <Badge
                      value={findings.length ? "Needs review" : "No field gaps"}
                    />
                  </div>
                  <p className="section-desc">
                    Checks cover missing owners, evidence and uncertain
                    interpretations. They do not certify architecture accuracy
                    or estate coverage.
                  </p>
                  {findings.map((f, i) => (
                    <button
                      className="finding"
                      key={i}
                      onClick={() => {
                        const el = m.elements.find((e) => e.id === f.id);
                        if (el) setInspect(el);
                      }}
                    >
                      <Icon name="question" />
                      {f.text}
                    </button>
                  ))}
                  {!findings.length && (
                    <div className="success-box">
                      <Icon name="check" />
                      Required ownership and evidence fields are present.
                      Stakeholder review is still needed.
                    </div>
                  )}
                </section>
              </div>
              <History revision={env.revision} />
            </>
          )}
          <footer className="app-footer">
            <span>ZENO / v0.4</span>
            <span>Single-user prototype · Local data · No live discovery</span>
          </footer>
        </main>
      </div>
      {modal}
      {modal && error && (
        <div role="alert" className="modal-error">
          {error}
        </div>
      )}
      {observationDraft && !modal && page==="worksheet" && view==="current" && <aside className="drawer model-inspector obs-drawer" aria-label="Observation capture">
        <div className="inspector-heading"><div><span className="eyebrow">FIREWALK OBSERVATION</span><h2>{observationDraft.name?"Review observation":"New observation"}</h2></div><button type="button" className="icon-btn" aria-label="Close observation" onClick={()=>setObservationDraft(null)}>×</button></div>
        {here?.id!==observationSession.current&&<p role="alert">Resume the original Firewalk before saving this draft.</p>}
        <ObservationForm key={observationDraft.id} initial={observationDraft} model={m} area={sid} actor={actor} firewalk={m.entries?.find(e=>e.id===observationSession.current)} busy={busy||here?.id!==observationSession.current} compact
          onCancel={()=>setObservationDraft(null)} onSave={async saved=>{
            const ok=await commit({...m,entries:[...(m.entries||[]).filter(e=>e.id!==saved.id),saved]},"Observation: "+saved.name);
            if(ok)setObservationDraft(null);return ok;
          }}/>
        {error&&<p role="alert">{error}</p>}
      </aside>}
      {inspect && !modal && !observationDraft && (
        <ModelInspector key={inspect.id+":"+sid} record={inspect} model={inspectorModel} scopeId={sid} actor={actor}
          active={active} busy={busy} error={error} readOnly={inspectorReadOnly}
          contributing={[...new Set([...(inspect.scopeContext?.[sid]?.firewalkIds||[]),...hist.filter(h=>h.session&&h.changes.some(c=>c.id===inspect.id)).map(h=>h.session)])]}
          onClose={()=>setInspect(null)}
          onTrace={inspectorReadOnly?undefined:()=>go(inspect.id)}
          onContinue={selection=>editInspector(inspect,selection)}
          onInspect={setInspect} onRemove={!inspectorReadOnly&&inspect.scopeIds.includes(sid)?()=>guard(x=>x.openRemoval(inspect)):undefined} onObservation={canObserve&&inspect.scopeIds.includes(sid)?(entry)=>captureObservation(inspect.id,entry):undefined}/>
      )}
    </div>
  );
}
function Empty({ text }: { text: string }) {
  return (
    <div className="empty">
      <Icon name="layers" size={28} />
      <p>{text}</p>
    </div>
  );
}
function ElementTable({
  elements,
  model,
  edit,
  remove,
  inspect,
}: {
  elements: ElementRecord[];
  model: Model;
  edit?: (e: ElementRecord) => void;
  remove?: (e: ElementRecord) => void;
  inspect?: (e: ElementRecord) => void;
}) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Element</th>
            <th>Type / level</th>
            <th>Owner</th>
            <th>Evidence</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {elements.map((e) => (
            <tr key={e.id}>
              <td>
                <button
                  className="entity-name"
                  onClick={() => (inspect ? inspect(e) : edit?.(e))}
                >
                  {e.name}
                </button>
                <small>
                  SID {e.id} ·{" "}
                  {model.scopes
                    .filter((s) => e.scopeIds.includes(s.id))
                    .map((s) => s.name)
                    .join(", ")}
                  {e.scopeIds.length > 1
                    ? " · Shared across " + e.scopeIds.length + " Focus Areas"
                    : ""}
                </small>
              </td>
              <td>
                {e.archimateType.replace(/([a-z])([A-Z])/g, "$1 $2")}
                <small>
                  {e.domain} · {representation(e)} · {e.level} level
                </small>
                {Object.entries(e.scopeContext||{}).filter(([,c])=>c.ports||c.protocol||c.endpoint).map(([area,c])=><small key={area} className="sid-register-context">{model.scopes.find(s=>s.id===area)?.name||area}: {[c.protocol,c.ports?"ports "+c.ports:"",c.endpoint].filter(Boolean).join(" · ")}</small>)}
              </td>
              <td>
                {e.owner || "Unassigned"}
                <small>{e.environment}</small>
              </td>
              <td>
                <span className="evidence-count">
                  {e.evidenceIds.length} linked
                </span>
              </td>
              <td>
                <Badge value={e.status} />
              </td>
              <td className="row-actions">
                {edit && (
                  <button
                    className="icon-btn"
                    aria-label={"Edit " + e.name}
                    onClick={() => edit(e)}
                  >
                    <Icon name="edit" size={16} />
                  </button>
                )}
                {remove && (
                  <button
                    className="icon-btn"
                    aria-label={"Remove " + e.name}
                    onClick={() => remove(e)}
                  >
                    <Icon name="trash" size={16} />
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!elements.length && (
        <Empty text="No elements here yet. Capture one from the source diagram, or link an element already recorded in another Focus Area." />
      )}
    </div>
  );
}
function RelationTable({
  relations,
  model,
  edit,
  remove,
}: {
  relations: Relation[];
  model: Model;
  edit?: (r: Relation) => void;
  remove?: (r: Relation) => void;
}) {
  const name = (id: string) =>
    model.elements.find((e) => e.id === id)?.name || id;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Relationship</th>
            <th>From / to</th>
            <th>Type / protocol</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {relations.map((r) => (
            <tr key={r.id}>
              <td>
                <button className="entity-name" onClick={() => edit?.(r)}>
                  {r.name || r.type}
                </button>
                <small>
                  SID {r.id} ·{" "}
                  {model.scopes
                    .filter((s) => r.scopeIds.includes(s.id))
                    .map((s) => s.name)
                    .join(", ")}
                </small>
              </td>
              <td>
                {name(r.source)}
                <small>to {name(r.target)}</small>
              </td>
              <td>
                {r.type}
                <small>{r.protocol || "Protocol not recorded"}{r.sourcePort||r.destinationPort?" · "+(r.sourcePort||"?")+" → "+(r.destinationPort||"?"):""}</small>
              </td>
              <td>
                <Badge value={r.status} />
              </td>
              <td className="row-actions">
                {edit && (
                  <button
                    className="icon-btn"
                    aria-label={"Edit " + r.name}
                    onClick={() => edit(r)}
                  >
                    <Icon name="edit" size={16} />
                  </button>
                )}
                {remove && (
                  <button
                    className="icon-btn"
                    aria-label={"Remove " + r.name}
                    onClick={() => remove(r)}
                  >
                    <Icon name="trash" size={16} />
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!relations.length && (
        <Empty text="Connect two captured elements to describe a dependency or technical flow." />
      )}
    </div>
  );
}
export function ElementForm({
  config,
  evidence,
  existing,
  domain,
  scopeId,
  onClose,
  onSave,
  onRemove,
  onReuse,
  initialType,
}: {
  initialType?:string;
  onRemove?: () => void;
  onReuse?: (query:string)=>void;
  config: Config;
  evidence: Model["evidence"];
  existing?: ElementRecord;
  domain: string;
  scopeId: string;
  busy: boolean;
  onClose: () => void;
  onSave: (e: ElementRecord) => Promise<void>;
}) {
  const defaults: Record<string, string> = {
    People: "BusinessActor",
    Processes: "BusinessProcess",
    Services: "BusinessService",
    Applications: "ApplicationComponent",
    Platforms: "Node",
    Networks: "CommunicationNetwork",
    Facilities: "Facility",
    Products: "Product",
    "Business value": "Value",
    "Financial value": "Value",
    "Social impact": "Outcome",
    Data: "DataObject",
    Information: "BusinessObject",
    Suppliers: "ApplicationComponent",
    Customers: "BusinessActor",
    Partners: "BusinessActor",
  };
  const [e, set] = useState<ElementRecord>(
    existing
      ? copy(existing)
      : {
          id: uid("EL"),
          name: "",
          domain,
          domainSide: representation({ domain } as ElementRecord),
          archimateType: initialType || defaults[domain] || "BusinessActor",
          level: "Logical",
          owner: "",
          environment: "Production",
          status: "Declared",
          description: "",
          evidenceIds: [],
          scopeIds: [scopeId],
          attributes: {},
        },
  );
  const [saving, setSaving] = useState(false);
  const change = (k: keyof ElementRecord, v: string) => set({ ...e, [k]: v });
  return (
    <Modal
      drawer
      title={existing ? "Edit canvas element" : "Capture an element"}
      onClose={onClose}
    >
      <form
        onSubmit={async (ev) => {
          ev.preventDefault();
          if (saving) return;
          setSaving(true);
          try {
            await onSave({
              ...e,
              domainSide: representation(e),
              name: e.name.trim(),
              owner: e.owner.trim(),
            });
          } finally {
            setSaving(false);
          }
        }}
      >
        <SidCopy id={e.id}/>
        {onReuse&&<Button onClick={()=>onReuse(e.name)}>Search / insert existing SID</Button>}
        <div className="form-grid">
          <Field label="Element name *">
            <input
              autoFocus
              required
              maxLength={160}
              value={e.name}
              onChange={(v) => change("name", v.target.value)}
              placeholder="e.g. Payments service"
            />
          </Field>
          <Field label="Domain">
            <select
              value={e.domain}
              onChange={(v) => change("domain", v.target.value)}
            >
              {config.domains.map((x) => (
                <option key={x} value={x}>
                  {domainLabel(x)}
                </option>
              ))}
            </select>
          </Field>
          <TypePicker
            config={config}
            value={e.archimateType}
            onChange={(v) => change("archimateType", v)}
          />
          <Field label="Domain representation">
            <input
              readOnly
              value={representation(e)}
              aria-label="Domain representation"
              title="Determined by the ACE canvas domain"
            />
            <small className="muted">
              Determined by the domain. Architecture level is separate.
            </small>
          </Field>
          <Field label="Architecture level">
            <select
              value={e.level}
              onChange={(v) => change("level", v.target.value)}
            >
              {config.levels.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <Field label="Owner / accountable team">
            <input
              value={e.owner}
              onChange={(v) => change("owner", v.target.value)}
              placeholder="Who can confirm this?"
            />
          </Field>
          <Field label="Environment">
            <select
              value={e.environment}
              onChange={(v) => change("environment", v.target.value)}
            >
              {[
                "Production",
                "Test",
                "Development",
                "Shared",
                "External",
                "Unknown",
              ].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <Field label="Evidence status">
            <select
              value={e.status}
              onChange={(v) => change("status", v.target.value)}
            >
              {["Declared", "Confirmed", "Uncertain"].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <div className="span2">
            <Field label="Description / source interpretation">
              <textarea
                rows={3}
                value={e.description}
                onChange={(v) => change("description", v.target.value)}
                placeholder="What does the diagram or stakeholder tell us?"
              />
            </Field>
          </div>
        </div>
        <ScopeDetails value={e.scopeContext?.[scopeId]||{}} evidence={evidence} element
          onChange={context=>set({...e,scopeContext:{...e.scopeContext,[scopeId]:context}})}/>
        {!!e.evidenceIds.length&&<details className="sid-sources"><summary>Canonical evidence · {e.evidenceIds.length}</summary>
          <div>{evidence.filter(v=>e.evidenceIds.includes(v.id)).map(v=><p key={v.id}>{evidenceLabel(v)}</p>)}</div>
        </details>}
        <p className="hint">Current Firewalk evidence is added on save.</p>
        <details className="advanced">
          <summary>Additional attributes</summary>
          <p className="section-desc">
            Optional key=value lines, such as hostname=payments.internal or
            dataClass=Confidential.
          </p>
          <textarea
            rows={4}
            defaultValue={Object.entries(e.attributes)
              .map(([k, v]) => k + "=" + v)
              .join("\n")}
            onChange={(v) => {
              const attrs: Record<string, string> = {};
              for (const line of v.target.value.split("\n")) {
                const i = line.indexOf("=");
                if (i > 0)
                  attrs[line.slice(0, i).trim()] = line.slice(i + 1).trim();
              }
              set({ ...e, attributes: attrs });
            }}
          />
        </details>
        {e.scopeIds.length > 1 && (
          <div className="hint">
            This element is shared across {e.scopeIds.length} Focus Areas.
            Canonical changes update every view. Focus Area details remain local.
          </div>
        )}
        <div className="form-actions">
          {onRemove && (
            <Button disabled={saving} onClick={onRemove}>
              Remove from Focus Area
            </Button>
          )}
          <Button onClick={onClose}>Cancel</Button>
          <button className="btn primary" type="submit" disabled={saving}>
            {saving ? "Saving…" : "Save to model"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
export function RelationForm({
  config,
  elements,
  evidence,
  existing,
  scopeId,
  onClose,
  onSave,
  endpoints,
  onRemove,
  onReuse,
}: {
  onRemove?: () => void;
  onReuse?: (query:string)=>void;
  endpoints?: { source: string; target: string };
  config: Config;
  elements: ElementRecord[];
  evidence: Model["evidence"];
  existing?: Relation;
  scopeId: string;
  onClose: () => void;
  onSave: (r: Relation) => Promise<void>;
}) {
  const [r, set] = useState<Relation>(
    existing
      ? copy(existing)
      : {
          id: uid("RF"),
          source: endpoints?.source || elements[0]?.id || "",
          target: endpoints?.target || elements[1]?.id || "",
          type: config.rules.Flow?.some(
            ([a, b]) =>
              a ===
                elements.find(
                  (e) => e.id === (endpoints?.source || elements[0]?.id),
                )?.archimateType &&
              b ===
                elements.find(
                  (e) => e.id === (endpoints?.target || elements[1]?.id),
                )?.archimateType,
          )
            ? "Flow"
            : "Association",
          name: "",
          protocol: "",
          data: "",
          status: "Declared",
          evidenceIds: [],
          scopeIds: [scopeId],
          verification: "",
        },
  );
  const [saving, setSaving] = useState(false);
  const change = (k: keyof Relation, v: string) => set({ ...r, [k]: v });
  const a = elements.find((e) => e.id === r.source),
    b = elements.find((e) => e.id === r.target);
  const validTypes = Object.entries(config.rules)
    .filter(
      ([, pairs]) =>
        !pairs ||
        pairs.some(
          ([x, y]) => a?.archimateType === x && b?.archimateType === y,
        ),
    )
    .map(([k]) => k);
  const valid = validTypes.includes(r.type) && r.source !== r.target;
  return (
    <Modal
      drawer
      title={existing ? "Edit relationship" : "Connect two elements"}
      onClose={onClose}
    >
      <form
        onSubmit={async (ev) => {
          ev.preventDefault();
          if (!valid || saving) return;
          setSaving(true);
          try {
            await onSave(r);
          } finally {
            setSaving(false);
          }
        }}
      >
        <SidCopy id={r.id}/>
        {onReuse&&<Button onClick={()=>onReuse(r.name)}>Search / insert existing flow SID</Button>}
        <div className="form-grid">
          <Field label="From element">
            <select
              value={r.source}
              onChange={(v) => change("source", v.target.value)}
            >
              {elements.map((e) => (
                <option value={e.id} key={e.id}>
                  {e.name} · {e.id}
                </option>
              ))}
            </select>
          </Field>
          <Field label="To element">
            <select
              value={r.target}
              onChange={(v) => change("target", v.target.value)}
            >
              {elements.map((e) => (
                <option value={e.id} key={e.id}>
                  {e.name} · {e.id}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Relationship type">
            <select
              value={r.type}
              onChange={(v) => change("type", v.target.value)}
            >
              {Object.keys(config.rules).map((t) => (
                <option value={t} key={t} disabled={!validTypes.includes(t)}>
                  {t}
                  {!validTypes.includes(t)
                    ? " · unavailable for this pair"
                    : ""}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Relationship name *">
            <input
              required
              value={r.name}
              onChange={(v) => change("name", v.target.value)}
              placeholder="e.g. Submits payment instruction"
            />
          </Field>
          <Field label="Declared protocol / mechanism">
            <input
              value={r.protocol}
              onChange={(v) => change("protocol", v.target.value)}
              placeholder="e.g. HTTPS / mTLS 443"
            />
          </Field>
          <Field label="Source port(s)">
            <input value={r.sourcePort||""} onChange={v=>change("sourcePort",v.target.value)} placeholder="Optional / dynamic"/>
          </Field>
          <Field label="Destination port(s)">
            <input value={r.destinationPort||""} onChange={v=>change("destinationPort",v.target.value)} placeholder="e.g. 443"/>
          </Field>
          <Field label="Information exchanged">
            <input
              value={r.data}
              onChange={(v) => change("data", v.target.value)}
              placeholder="e.g. Tokenized payment instruction"
            />
          </Field>
          <Field label="Evidence status">
            <select
              value={r.status}
              onChange={(v) => change("status", v.target.value)}
            >
              {["Declared", "Confirmed", "Uncertain"].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
        </div>
        {!valid && (
          <div className="alert">
            Select different endpoints and a supported relationship. Available
            types: {validTypes.join(", ")}. An Association records a general
            link; it does not prove a specific dependency.
          </div>
        )}
        <Field label="Discovery question / verification needed">
          <textarea
            rows={3}
            value={r.verification}
            onChange={(v) => change("verification", v.target.value)}
            placeholder="What should technical discovery establish about this connection?"
          />
        </Field>
        <ScopeDetails value={r.scopeContext?.[scopeId]||{}} evidence={evidence} element={false}
          onChange={context=>set({...r,scopeContext:{...r.scopeContext,[scopeId]:context}})}/>
        {!!r.evidenceIds.length&&<details className="sid-sources"><summary>Canonical evidence · {r.evidenceIds.length}</summary>
          <div>{evidence.filter(v=>r.evidenceIds.includes(v.id)).map(v=><p key={v.id}>{evidenceLabel(v)}</p>)}</div>
        </details>}
        <p className="hint">Different endpoints or ports can describe a distinct connection. Reuse only the same flow SID.</p>
        <div className="hint">
          A protocol or verification question creates a proposed discovery point
          automatically. Sensor placement still requires technical review.
        </div>
        <div className="form-actions">
          {onRemove && (
            <Button disabled={saving} onClick={onRemove}>
              Remove from Focus Area
            </Button>
          )}
          <Button onClick={onClose}>Cancel</Button>
          <button
            className="btn primary"
            type="submit"
            disabled={!valid || saving}
          >
            {saving ? "Saving…" : "Save relationship"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
function QuestionForm({
  elements,
  relationships,
  existing,
  scopeId,
  onClose,
  onSave,
}: {
  elements: ElementRecord[];
  relationships: Relation[];
  existing?: Question;
  scopeId: string;
  onClose: () => void;
  onSave: (q: Question) => Promise<void>;
}) {
  const [q, set] = useState<Question>(
    existing
      ? copy(existing)
      : {
          id: uid("Q"),
          scopeId,
          targetId: "",
          text: "",
          owner: "",
          status: "Open",
          resolution: "",
        },
  );
  const [saving, ss] = useState(false);
  return (
    <Modal
      title={existing ? "Review an open question" : "Record a question"}
      onClose={onClose}
    >
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (saving) return;
          ss(true);
          try {
            await onSave(q);
          } finally {
            ss(false);
          }
        }}
      >
        <Field label="Question *">
          <textarea
            autoFocus
            rows={3}
            required
            value={q.text}
            onChange={(e) => set({ ...q, text: e.target.value })}
          />
        </Field>
        <div className="form-grid">
          <Field label="Target element or connection">
            <select
              value={q.targetId}
              onChange={(e) => set({ ...q, targetId: e.target.value })}
            >
              <option value="">Focus Area question</option>
              {elements.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name}
                </option>
              ))}
              {relationships.map((x) => (
                <option key={x.id} value={x.id}>
                  Flow: {x.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Who should answer?">
            <input
              value={q.owner}
              onChange={(e) => set({ ...q, owner: e.target.value })}
            />
          </Field>
          <Field label="Status">
            <select
              value={q.status}
              onChange={(e) => set({ ...q, status: e.target.value })}
            >
              <option>Open</option>
              <option>Resolved</option>
            </select>
          </Field>
        </div>
        <Field
          label={
            q.status === "Resolved"
              ? "Answer / evidence reference *"
              : "Answer / notes"
          }
        >
          <textarea
            rows={3}
            required={q.status === "Resolved"}
            value={q.resolution}
            onChange={(e) => set({ ...q, resolution: e.target.value })}
          />
        </Field>
        <div className="form-actions">
          <Button onClick={onClose}>Cancel</Button>
          <button className="btn primary" disabled={saving} type="submit">
            {saving ? "Saving…" : "Save question"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
function ScopeForm({
  people,
  onClose,
  onSave,
  existing,
}: {
  people: string[];
  existing?: Scope;
  onClose: () => void;
  onSave: (s: Scope) => Promise<void>;
}) {
  const [s, set] = useState<Scope>(
    existing
      ? copy(existing)
      : {
          id: uid("SC"),
          name: "",
          purpose: "",
          owner: "",
          boundaries: "",
          status: "In progress",
        },
  );
  const [saving, ss] = useState(false);
  return (
    <Modal
      title={existing ? "Edit Focus Area" : "Create a Focus Area"}
      onClose={onClose}
    >
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (saving) return;
          ss(true);
          try {
            await onSave(s);
          } finally {
            ss(false);
          }
        }}
      >
        <Field label="Focus Area name *">
          <input
            autoFocus
            required
            value={s.name}
            onChange={(e) => set({ ...s, name: e.target.value })}
            placeholder="e.g. Customer identity"
          />
        </Field>
        <Field label="Purpose">
          <textarea
            rows={2}
            value={s.purpose}
            onChange={(e) => set({ ...s, purpose: e.target.value })}
          />
        </Field>
        <Field label="Focus Area lead">
          <input
            value={s.owner}
            onChange={(e) => set({ ...s, owner: e.target.value })}
          />
        </Field>
        <Field label="Boundaries / exclusions">
          <textarea
            rows={3}
            value={s.boundaries}
            onChange={(e) => set({ ...s, boundaries: e.target.value })}
          />
        </Field>
        <Field label="Assigned consultants">
          <div className="chips">
            {people.map((n) => (
              <label key={n}>
                <input
                  type="checkbox"
                  checked={s.team?.includes(n) || false}
                  onChange={(e) =>
                    set({
                      ...s,
                      team: e.target.checked
                        ? [...(s.team || []), n]
                        : (s.team || []).filter((v) => v !== n),
                    })
                  }
                />
                {n}
              </label>
            ))}
          </div>
        </Field>
        <Field label="Focus Area status">
          <select
            value={s.status}
            onChange={(e) => set({ ...s, status: e.target.value })}
          >
            <option>In progress</option>
            <option>Ready for review</option>
            <option>Reviewed</option>
          </select>
        </Field>
        <div className="hint">
          A new Focus Area starts empty. Reuse shared elements through “Link
          existing”.
        </div>
        <div className="form-actions">
          <Button onClick={onClose}>Cancel</Button>
          <button className="btn primary" disabled={saving} type="submit">
            {saving
              ? "Saving…"
              : existing
                ? "Save Focus Area"
                : "Create Focus Area"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
function EvidencePage({
  model,
  busy,
  onView,
  onEdit,
  onLifecycle,
  onUpload,
}: {
  model: Model;
  busy: boolean;
  onView: (id: string) => void;
  onEdit: (e: Model["evidence"][number]) => void;
  onLifecycle: (e: Model["evidence"][number]) => Promise<void>;
  onUpload: (f: File) => Promise<void>;
}) {
  const [filter, setFilter] = useState("Active");
  const activeCount = model.evidence.filter(isActiveEvidence).length;
  const filtered = model.evidence.filter((e) => filter === "All" || (filter === "Active" ? isActiveEvidence(e) : !isActiveEvidence(e)));
  return (
    <section className="panel">
      <div className="panel-title">
        <div>
          <h2>Source documents</h2>
          <p className="section-desc">
            PNG, JPEG or PDF · maximum 15 MB · stored on this machine.
          </p>
        </div>
        <label className={"btn primary upload " + (busy ? "disabled" : "")}>
          <Icon name="plus" />
          {busy ? "Attaching…" : "Attach evidence"}
          <input
            type="file"
            disabled={busy}
            accept="image/png,image/jpeg,application/pdf"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) onUpload(f);
              e.target.value = "";
            }}
          />
        </label>
      </div>
      <div className="table-toolbar">
        <div className="tabs" aria-label="Evidence lifecycle">
          {["Active", "Deprecated", "All"].map((label) => (
            <button type="button" key={label} className={filter === label ? "active" : ""} aria-pressed={filter === label} onClick={() => setFilter(label)}>
              {label}<span>{label === "Active" ? activeCount : label === "Deprecated" ? model.evidence.length - activeCount : model.evidence.length}</span>
            </button>
          ))}
        </div>
      </div>
      {!filtered.length && <Empty text={filter === "Deprecated" ? "No deprecated evidence." : "No evidence in this view."} />}
      <div className="evidence-grid">
        {filtered.map((e) => (
          <article className="evidence-card" key={e.id}>
            <div className="evidence-thumb">
              {e.kind === "Diagram" ? (
                <img src={e.url} alt={e.name} />
              ) : (
                <Icon name="file" size={45} />
              )}
            </div>
            <div>
              <Badge value={e.kind} />{" "}<Badge value={isActiveEvidence(e) ? "Active" : "Deprecated"} />
              <h3>
                {e.name} {e.edition}
              </h3>
              <small>
                {model.evidence.some((x) => x.previous === e.id)
                  ? "Superseded"
                  : e.review || "Pending"}{" "}
                · {e.categories}
              </small>
              <p>
                {e.notes ||
                  "Attached source. Link it to the relevant ACE canvas records."}
              </p>
              <small>
                {e.date} · {e.author || "Author not recorded"}
              </small>
              <div className="inline-actions">
                <Button onClick={() => onView(e.id)}>View source</Button>
                <Button disabled={busy} onClick={() => onEdit(e)}>Edit metadata</Button>
                <Button disabled={busy} className={isActiveEvidence(e) ? "deprecate-btn" : ""} onClick={() => onLifecycle(e)}>
                  {isActiveEvidence(e) ? "Deprecate" : "Reactivate"}
                </Button>
                <span className="evidence-count">
                  {
                    model.elements.filter((x) => x.evidenceIds.includes(e.id))
                      .length
                  }{" "}
                  elements linked
                </span>
              </div>
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}
function History({ revision }: { revision: number }) {
  const [h, set] = useState<
    { revision: number; date: string; summary: string }[]
  >([]);
  useEffect(() => {
    request<typeof h>("/api/history")
      .then(set)
      .catch(() => {});
  }, [revision]);
  return (
    <section className="panel">
      <div className="panel-title">
        <h2>Recent model changes</h2>
        <Icon name="clock" />
      </div>
      {h.length ? (
        <div className="history-list">
          {h.map((x) => (
            <div key={x.revision}>
              <span className="history-rev">r{x.revision}</span>
              <strong>{x.summary}</strong>
              <small>{new Date(x.date).toLocaleString()}</small>
            </div>
          ))}
        </div>
      ) : (
        <Empty text="Your canvas changes will appear here." />
      )}
    </section>
  );
}
function Architecture({
  model,
  visible,
  scopeId,
  onInspect,
  onSaveLayout,
  config,
  readOnly=false,
}: {
  readOnly?:boolean;
  visible: string[];
  config: Config;
  model: Model;
  scopeId: string;
  onInspect: (e: ElementRecord) => void;
  onSaveLayout: (
    v: string,
    p: Record<string, { x: number; y: number }>,
  ) => Promise<boolean>;
}) {
  const categories = [
    "Motivation",
    "Strategy",
    "Business",
    "Application",
    "Data",
    "Technology",
    "Physical",
    "Implementation & migration",
    "Composite",
  ];
  const category=(t:string)=>t==="DataObject"?"Data":config.typeGroup?.[t]||"Application";
  const [showEmpty,SE]=useState(false),[hidden,H]=useState<string[]>([]),[groupsVisible,GV]=useState(false);
  const [overlay, toggleOverlay] = useState(false);
  const confidence = (el: ElementRecord) =>
    model.entries?.some(
      (x) =>
        x.kind === "Observations" &&
        observationStatus(x)==="Open" && observationConfidence(x)==="Conflicting" &&
        x.links.includes(el.id),
    )
      ? "Conflict"
      : !el.evidenceIds.length
        ? "No source"
        : el.status;
  const [view, setView] = useState("all"),
    [dirty, setDirty] = useState(false),
    [saving, ss] = useState(false),
    [drag, setDrag] = useState<{ id: string; dx: number; dy: number } | null>(
      null,
    );
  const all = model.elements.filter((e) =>
    e.scopeIds.some((i) => visible.includes(i)),
  );
  const elements=all.filter(e=>!hidden.includes(category(e.archimateType))&&(
    view==="application"?["Application","Data"].includes(category(e.archimateType)):
    view==="technology"?["Technology","Physical","Application"].includes(category(e.archimateType)):
    view==="business"?["Motivation","Strategy","Business"].includes(category(e.archimateType)):
    view==="migration"?["Motivation","Strategy","Implementation & migration"].includes(category(e.archimateType)):true));
  const layers=categories.filter(g=>!hidden.includes(g)&&(showEmpty||elements.some(e=>category(e.archimateType)===g)));
  const fills=layers.map(g=>ARCHIMATE_COLOURS[g==="Data"?"Application":g]);
  const rowOf=(t:string)=>Math.max(0,layers.indexOf(category(t)));
  const heights=layers.map(g=>Math.max(180,Math.ceil(elements.filter(e=>category(e.archimateType)===g).length/5)*140+48));
  const laneY=(row:number)=>55+heights.slice(0,row).reduce((a,b)=>a+b+30,0);
  const ids = new Set(elements.map((e) => e.id));
  const rels = model.relationships.filter(
    (r) =>
      r.scopeIds.some((i) => visible.includes(i)) &&
      ids.has(r.source) &&
      ids.has(r.target),
  );
  function initial(useSaved=true) {
    const p:Record<string,{x:number;y:number}>={};
    // Order connected records together and avoid a single arbitrarily long horizontal row.
    const seen=new Set<string>(),ordered:ElementRecord[]=[];
    const visit=(id:string)=>{if(seen.has(id))return;const e=elements.find(r=>r.id===id);if(!e)return;seen.add(id);ordered.push(e);rels.filter(r=>r.source===id||r.target===id).sort((a,b)=>a.id.localeCompare(b.id)).forEach(r=>visit(r.source===id?r.target:r.source));};
    elements.filter(e=>!rels.some(r=>r.target===e.id)).forEach(e=>visit(e.id));elements.forEach(e=>visit(e.id));
    for(const g of layers){const row=layers.indexOf(g);ordered.filter(e=>category(e.archimateType)===g).forEach((e,col)=>{
      const normal={x:65+(col%5)*285,y:laneY(row)+40+Math.floor(col/5)*140};
      const saved=model.layouts[view]?.[e.id];
      p[e.id]=useSaved&&saved&&saved.y>=laneY(row)+20&&saved.y+100<=laneY(row)+heights[row]?saved:normal;
    });}
    return p;
  }
  const [pos, setPos] =
    useState<Record<string, { x: number; y: number }>>(()=>initial());
  useEffect(() => {
    setPos(initial());
    setDirty(false);
  }, [view, scopeId, model, showEmpty, hidden]);
  const width = Math.max(1080, ...Object.values(pos).map((p) => p.x + 330)),
    height = Math.max(
      laneY(layers.length)+15,
      ...Object.values(pos).map((p) => p.y + 180),
    );
  const { viewport, zoom, setZoom, fit, automatic } = useFittedViewport(
    width,
    scopeId + ":" + view + ":" + Boolean(elements.length),
  );
  const move = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!drag) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const scale = rect.width / width;
    setPos((p) => ({
      ...p,
      [drag.id]: {
        x: Math.max(20, (e.clientX - rect.left) / scale - drag.dx),
        y: Math.max(laneY(rowOf(elements.find(r=>r.id===drag.id)!.archimateType))+25, Math.min(laneY(rowOf(elements.find(r=>r.id===drag.id)!.archimateType))+heights[rowOf(elements.find(r=>r.id===drag.id)!.archimateType)]-100, (e.clientY - rect.top) / scale - drag.dy)),
      },
    }));
    setDirty(true);
  };
  return (
    <section className="panel architecture-panel">
      <div className="table-toolbar">
        <div className="tabs">
          {[
            ["all", "Layered model"],
            ["business","Business context"],
            ["application", "Application & data"],
            ["technology", "Technology"],
            ["discovery", "Discovery overlay"],
            ["migration","Migration context"],
          ].map(([k, t]) => (
            <button
              className={view === k ? "active" : ""}
              key={k}
              onClick={() => {
                if (!dirty || confirm("Discard unsaved layout changes?"))
                  setView(k);
              }}
            >
              {t}
            </button>
          ))}
        </div>
        <div className="inline-actions">
          <button
            className="btn"
            aria-pressed={overlay}
            onClick={() => toggleOverlay(!overlay)}
          >
            {overlay ? "Hide confidence" : "Confidence"}
          </button>
          <button
            className="icon-btn"
            aria-label="Zoom out"
            onClick={() => setZoom(Math.max(0.05, zoom - 0.1))}
          >
            −
          </button>
          <span className="muted">{Math.round(zoom * 100)}%</span>
          <button
            className="icon-btn"
            aria-label="Zoom in"
            onClick={() => setZoom(Math.min(1.5, zoom + 0.1))}
          >
            +
          </button>
          <button
            className="btn"
            onClick={fit}
            aria-pressed={automatic}
            title="Fit architecture to available width"
          >
            Fit
          </button>
          <Button
            disabled={readOnly}
            onClick={() => {
              setPos(initial(false));
              setDirty(true);
            }}
          >
            Auto layout
          </Button>
          <Button
            primary
            disabled={readOnly || !dirty || saving}
            onClick={async () => {
              ss(true);
              try {
                if (await onSaveLayout(view, pos)) setDirty(false);
              } finally {
                ss(false);
              }
            }}
          >
            {saving ? "Saving…" : "Save layout"}
          </Button>
        </div>
      </div>
      <div className="architecture-legend"><label><input type="checkbox" checked={showEmpty} onChange={e=>SE(e.target.checked)}/> Show empty categories</label><label><input type="checkbox" checked={groupsVisible} onChange={e=>GV(e.target.checked)}/> Grouping boundaries</label>
        <details><summary>Categories</summary>{categories.map(g=><label key={g}><input type="checkbox" checked={!hidden.includes(g)} onChange={e=>H(e.target.checked?hidden.filter(v=>v!==g):[...hidden,g])}/>{g}</label>)}</details>

        {layers.map((name, row) => (
          <span key={name}>
            <i
              style={{ background: fills[row], border: "1px solid #b8c3d4" }}
            />
            {name}
          </span>
        ))}
        <span className="muted">
          Click to inspect · Drag to arrange · Content is edited in the ACE
          canvas
        </span>
      </div>
      {!elements.length ? (
        <Empty text="No elements in this view yet. Capture the relevant domains through the ACE canvas." />
      ) : (
        <div className="canvas-scroll" ref={viewport}>
          <svg
            width={width * zoom}
            height={height * zoom}
            viewBox={`0 0 ${width} ${height}`}
            onPointerMove={move}
            onPointerUp={() => setDrag(null)}
            onPointerCancel={() => setDrag(null)}
            className="architecture-svg"
          >
            <defs>
              <pattern
                id="dots"
                width="22"
                height="22"
                patternUnits="userSpaceOnUse"
              >
                <circle className="architecture-dot" cx="2" cy="2" r="1" fill="#dce0ee" />
              </pattern>
            </defs>
            <rect width="100%" height="100%" fill="url(#dots)" />
            {layers.map((label, row) => (
              <g key={label} className="architecture-lane" data-layer={label}>
                <rect
                  x="20"
                  y={laneY(row)}
                  width={width - 40}
                  height={heights[row]}
                  rx="10"
                  fill={fills[row]}
                  opacity=".7"
                />
                <text
                  x="35"
                  y={laneY(row)+23}
                  fontSize="12"
                  fill="#67738a"
                  letterSpacing="1"
                >
                  {label.toUpperCase()}
                </text>
              </g>
            ))}
            {groupsVisible&&elements.filter(e=>e.archimateType==="Grouping"||e.archimateType==="Location").map(g=>{
              const members=rels.filter(r=>r.source===g.id&&["Aggregation","Composition"].includes(r.type)).map(r=>pos[r.target]).filter(Boolean);
              if(!members.length)return null;
              const minX=Math.min(...members.map(p=>p.x))-10,minY=Math.min(...members.map(p=>p.y))-12,maxX=Math.max(...members.map(p=>p.x))+250,maxY=Math.max(...members.map(p=>p.y))+112;
              return <g key={g.id} className="architecture-boundary" pointerEvents="none"><rect x={minX} y={minY} width={maxX-minX} height={maxY-minY} fill="none" stroke="#7355a3" strokeDasharray="7 4" rx="9"/><text x={minX+8} y={minY-3} fontSize="11" fill="#7355a3">{g.name} · {g.id}</text></g>;
            })}
            {rels.map((r, i) => {
              const a = pos[r.source],
                b = pos[r.target];
              if (!a || !b) return null;
              const horizontal = Math.abs(b.x - a.x) > Math.abs(b.y - a.y);
              const parallel=rels.filter(other=>(other.source===r.source&&other.target===r.target)||(other.source===r.target&&other.target===r.source));
              const offset=(parallel.findIndex(other=>other.id===r.id)-(parallel.length-1)/2)*Math.min(24,75/Math.max(1,parallel.length-1));
              const ax = horizontal ? a.x + (b.x > a.x ? 240 : 0) : a.x + 120 + offset,
                ay = horizontal ? a.y + 50 + offset : a.y + (b.y > a.y ? 100 : 0),
                bx = horizontal ? b.x + (b.x > a.x ? 0 : 240) : b.x + 120 + offset,
                by = horizontal ? b.y + 50 + offset : b.y + (b.y > a.y ? 0 : 100);
              const mid = horizontal ? (ax + bx) / 2 : (ay + by) / 2;
              const d = horizontal
                ? `M${ax} ${ay} C${mid} ${ay},${mid} ${by},${bx} ${by}`
                : `M${ax} ${ay} C${ax} ${mid},${bx} ${mid},${bx} ${by}`;
              const angle = horizontal
                ? b.x > a.x
                  ? 0
                  : 180
                : b.y > a.y
                  ? 90
                  : -90;
              return (
                <ArchiMateConnection
                  key={r.id}
                  type={r.type}
                  d={d}
                  start={{ x: ax, y: ay, angle }}
                  end={{ x: bx, y: by, angle }}
                  label={r.name+" · SID "+r.id+(r.destinationPort?" · port "+r.destinationPort:"")}
                >
                  <text
                    x={(ax + bx) / 2}
                    y={(ay + by) / 2 - 8 - (i % 2) * 3}
                    textAnchor="middle"
                    fontSize="11"
                    fill="#706183"
                    paintOrder="stroke"
                    stroke="#f7f9fc"
                    strokeWidth="5"
                  >
                    {view === "discovery" && r.verification ? "Verify: " : ""}
                    {view === "discovery" ? r.protocol || r.type : r.type}{r.destinationPort?" · "+r.destinationPort:""}
                  </text>
                </ArchiMateConnection>
              );
            })}
            {elements.map((el) => {
              const p = pos[el.id];
              if (!p) return null;
              return (
                <g
                  key={el.id}
                  transform={`translate(${p.x},${p.y})`}
                  className="arch-node"
                  role="button"
                  tabIndex={0}
                  aria-label={"Inspect " + el.name}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") onInspect(el);
                  }}
                  onDoubleClick={() => onInspect(el)}
                  onPointerDown={(e) => {
                    if(readOnly)return;
                    const rect =
                      e.currentTarget.ownerSVGElement!.getBoundingClientRect();
                    const scale = rect.width / width;
                    e.currentTarget.setPointerCapture(e.pointerId);
                    setDrag({
                      id: el.id,
                      dx: (e.clientX - rect.left) / scale - p.x,
                      dy: (e.clientY - rect.top) / scale - p.y,
                    });
                  }}
                  onClick={() => {
                    if (!dirty) onInspect(el);
                  }}
                >
                  <title>{el.name+" · SID "+el.id}</title>
                  <ArchiMateSymbol type={el.archimateType} />
                  <text x="14" y="91" fontSize="9" fill="#6d5a96">{el.id}</text>
                  <text x="14" y="23" fontSize="10" fill="#65748b">
                    {el.archimateType}
                  </text>
                  <text
                    x="14"
                    y="49"
                    fontSize="14"
                    fontWeight="600"
                    fill="#24344c"
                  >
                    {el.name.length > 28 ? el.name.slice(0, 27) + "…" : el.name}
                  </text>
                  <text
                    x="14"
                    y="76"
                    fontSize="11"
                    fill={
                      overlay
                        ? confidence(el) === "Confirmed"
                          ? "#007448"
                          : confidence(el) === "Declared"
                            ? "#3454a2"
                            : "#bc3a36"
                        : "#67758a"
                    }
                  >
                    {overlay ? confidence(el) : el.status} ·{" "}
                    {el.owner.length > 20
                      ? el.owner.slice(0, 19) + "…"
                      : el.owner || "Owner missing"}
                  </text>
                  {view === "discovery" &&
                    model.questions.some(
                      (q) => q.targetId === el.id && q.status === "Open",
                    ) && (
                      <g>
                        <circle cx="232" cy="3" r="11" fill="#8c58d8" />
                        <text
                          x="232"
                          y="7"
                          fontSize="12"
                          textAnchor="middle"
                          fill="white"
                        >
                          ?
                        </text>
                      </g>
                    )}
                </g>
              );
            })}
          </svg>
        </div>
      )}
      <div className="hint">
        <Icon name="layers" />
        ArchiMate 3.2 iconic notation matches the Symbols reference: shared type
        glyphs, relationship lines and endpoint decorations. XML exports retain
        typed model identities and layouts; desktop theme and routing
        preferences may differ.
      </div>
    </section>
  );
}
if (typeof document !== "undefined")
  createRoot(document.getElementById("root")!).render(<App />);
function EvidenceForm({
  sources,
  evidence,
  onClose,
  onSave,
}: {
  sources: Model["evidence"];
  evidence: Model["evidence"][number];
  onClose: () => void;
  onSave: (e: Model["evidence"][number]) => Promise<void>;
}) {
  const [e, set] = useState(copy(evidence)),
    [saving, ss] = useState(false);
  return (
    <Modal title="Source provenance" onClose={onClose}>
      <form
        onSubmit={async (ev) => {
          ev.preventDefault();
          if (saving) return;
          ss(true);
          try {
            await onSave(e);
          } finally {
            ss(false);
          }
        }}
      >
        <Field label="Source title *">
          <input
            autoFocus
            required
            value={e.name}
            onChange={(v) => set({ ...e, name: v.target.value })}
          />
        </Field>
        <div className="form-grid">
          <Field label="Author / supplying team">
            <input
              value={e.author}
              onChange={(v) => set({ ...e, author: v.target.value })}
            />
          </Field>
          <Field label="Document date">
            <input
              type="date"
              value={e.date}
              onChange={(v) => set({ ...e, date: v.target.value })}
            />
          </Field>
        </div>
        <Field label="Version">
          <input
            value={e.edition || ""}
            onChange={(v) => set({ ...e, edition: v.target.value })}
          />
        </Field>
        <Field label="Replaces earlier source">
          <select
            value={e.previous || ""}
            onChange={(v) => set({ ...e, previous: v.target.value })}
          >
            <option value="">None</option>
            {sources
              .filter((x) => x.id !== e.id)
              .map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name} {x.edition}
                </option>
              ))}
          </select>
        </Field>
        <Field label="Categories (comma separated)">
          <input
            value={e.categories || ""}
            onChange={(v) => set({ ...e, categories: v.target.value })}
          />
        </Field>
        <Field label="Review">
          <select
            value={e.review || "Pending"}
            onChange={(v) => set({ ...e, review: v.target.value })}
          >
            {["Pending", "Partial", "Reviewed", "Superseded"].map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
        </Field>
        <Field label="Revision, limitations and source notes">
          <textarea
            rows={4}
            value={e.notes}
            onChange={(v) => set({ ...e, notes: v.target.value })}
          />
        </Field>
        <div className="hint">
          The attachment and evidence ID remain unchanged. All linked ACE canvas
          records retain this source reference.
        </div>
        <div className="form-actions">
          <Button onClick={onClose}>Cancel</Button>
          <button type="submit" disabled={saving} className="btn primary">
            {saving ? "Saving…" : "Save provenance"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
