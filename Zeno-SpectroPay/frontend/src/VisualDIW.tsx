import { ObservationBadge, observationCount } from "./Observations";
import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ElementRecord, Model, Relation, Subdomain } from "./types";
import { DOMAIN_PARENTS, domainRepresentation } from "./diwDomains";
import { useFittedViewport } from "./useFittedViewport";

export const representation = (e: ElementRecord) =>
  domainRepresentation(e.domain);
const label = (value: string) => value.replace(/([a-z])([A-Z])/g, "$1 $2");
const GROUPS = [
  {
    title: "Business & operating domains",
    className: "business-group",
    domains: [
      "Products",
      "Services",
      "Information",
      "People",
      "Processes",
      "Facilities",
    ],
  },
  {
    title: "Information technology",
    className: "technology-group",
    domains: [
      "Information technology",
      "Applications",
      "Platforms",
      "Networks",
      "Data",
    ],
  },
];
const EXTERNAL = [
  "External parties",
  "Public",
  "Trusted parties",
  "Customers",
  "Partners",
  "Suppliers",
  "Hostile entities",
  "Public Internet",
];

type Props = {
  mark?: Set<string>;
  model: Model;
  scopeId: string;
  busy: boolean;
  onAdd: (domain: string, subgroup?:string, type?:string) => void;
  onLink: (domain: string, subgroup?:string, sid?:string) => void;
  types?:string[];
  editable?:boolean;
  layoutEditable?:boolean;
  onReorder?:(from:string,to:string)=>void;
  onGroup?:(domain:string,groupId?:string)=>void;
  onMove?:(id:string,domain:string,group:string)=>void;
  onReuseFlow: () => void;
  onInspect: (element: ElementRecord) => void;
  onConnect: (source: string, target: string) => void;
  onInspectRelation: (r: Relation) => void;
  onQuestion: () => void;
  onObservation?:()=>void;
};
type Box = { x: number; y: number; w: number; h: number };
// Collapse is a view preference, not an architecture or Firewalk change.
export const groupAnchor=(id:string)=>"subdomain:"+id;
export function toggleAceSubdomain(state:Record<string,string[]>,scopeId:string,id:string){
 const list=state[scopeId]||[];
 return {...state,[scopeId]:list.includes(id)?list.filter(x=>x!==id):[...list,id]};
}
export function aceEndpointMap(elements:ElementRecord[],groups:Subdomain[],scopeId:string,collapsed:string[]){
 const closed=new Set(collapsed),valid=new Map(groups.map(g=>[g.id,g.domain]));
 return Object.fromEntries(elements.map(el=>{const g=el.scopeContext?.[scopeId]?.subdomainId;return [el.id,g&&closed.has(g)&&valid.get(g)===el.domain?groupAnchor(g):el.id]}));
}
export function visibleAceFlows(relationships:Relation[],endpoints:Record<string,string>){
 return relationships.filter(r=>endpoints[r.source]&&endpoints[r.target]&&!(endpoints[r.source]===endpoints[r.target]&&endpoints[r.source].startsWith("subdomain:")));
}
export function AceSubdomain({group,count,collapsed,onToggle,children,dropHandlers={},active=false}:{group:Subdomain;count:number;collapsed:boolean;onToggle:()=>void;children:React.ReactNode;dropHandlers?:React.HTMLAttributes<HTMLElement>;active?:boolean}){
 const bodyId="ace-subdomain-"+group.id;
 return <section {...dropHandlers} data-ace-subdomain={group.id} className={"diw-subdomain "+(collapsed?"collapsed ":"")+(active?"diw-drop-active":"")}>
   <button type="button" className="diw-subdomain-toggle" aria-expanded={!collapsed} aria-controls={bodyId} data-diw-anchor={groupAnchor(group.id)} title={(collapsed?"Expand ":"Collapse ")+group.name} onClick={e=>{e.stopPropagation();onToggle()}}>
    <span className="diw-subdomain-chevron" aria-hidden="true">{collapsed?"▸":"▾"}</span><span className="diw-subdomain-name">{group.name}</span><span className="diw-count">{count}</span>
   </button>
   <div id={bodyId} hidden={collapsed} className="diw-subdomain-body">{!collapsed&&children}</div>
 </section>
}
export function VisualDIW({
  mark,
  model,
  scopeId,
  busy,
  onAdd,
  onLink,
  onReuseFlow,
  onInspect,
  onConnect,
  onInspectRelation,
  onQuestion,
  onObservation,types=[],editable=false,layoutEditable=false,onGroup,onMove,onReorder,
}: Props) {
  const elements = model.elements.filter((e) => e.scopeIds.includes(scopeId));
  const relationships = model.relationships.filter((r) =>
    r.scopeIds.includes(scopeId),
  );
  const scope = model.scopes.find((s) => s.id === scopeId)!;
  const groups=model.subdomains?.filter(g=>g.workspaceId===scope.workspace)||[];
  const [collapsedByScope,setCollapsedByScope]=useState<Record<string,string[]>>({});
  const collapsed=collapsedByScope[scopeId]||[];
  const endpoints=aceEndpointMap(elements,groups,scopeId,collapsed);
  const [mode, setMode] = useState<"inspect" | "connect">("inspect");
  const [source, setSource] = useState<string | null>(null),
    [selected, setSelected] = useState<string | null>(null);
  const [selectedFlow,setSelectedFlow]=useState<string|null>(null);
  const [relationshipFilter, setRelationshipFilter] = useState<
    "all" | "selected" | "none"
  >("all");
  const [map, setMap] = useState<Record<string, Box>>({}),
    [size, setSize] = useState({ width: 1520, height: 1100 });
  const canvas = useRef<HTMLDivElement>(null);
  const {
    viewport: scroll,
    zoom,
    setZoom,
    fit,
    automatic,
  } = useFittedViewport(size.width, scopeId);
  const panning = useRef<{
    x: number;
    y: number;
    left: number;
    top: number;
  } | null>(null);
  useEffect(() => {
    setSource(null);
    setSelected(null);
    setSelectedFlow(null);
    setMode("inspect");
  }, [scopeId]);
  useEffect(() => {
    if (source && !elements.some((e) => e.id === source)) setSource(null);
  }, [source, elements]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSource(null);
        setMode("inspect");
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useLayoutEffect(() => {
    const root = canvas.current;
    if (!root) return;
    let frame = 0;
    const measure = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const rect = root.getBoundingClientRect(),
          scale = rect.width / root.offsetWidth;
        const coords: Record<string, Box> = {};
        root
          .querySelectorAll<HTMLElement>("[data-diw-element],[data-diw-anchor]")
          .forEach((node) => {
            const r = node.getBoundingClientRect();
            coords[(node.dataset.diwAnchor||node.dataset.diwElement)!] = {
              x: (r.left - rect.left) / scale,
              y: (r.top - rect.top) / scale,
              w: r.width / scale,
              h: r.height / scale,
            };
          });
        setMap(coords);
        setSize({ width: root.offsetWidth, height: root.offsetHeight });
      });
    };
    const observer = new ResizeObserver(measure);
    observer.observe(root);
    root
      .querySelectorAll<HTMLElement>("[data-diw-element],[data-diw-anchor]")
      .forEach((n) => observer.observe(n));
    measure();
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [model, scopeId, zoom, collapsedByScope]);
  const select = (el: ElementRecord) => {
    if (busy) return;
    setSelected(el.id);
    setSelectedFlow(null);
    if (mode === "connect") {
      if (!source) {
        setSource(el.id);
        return;
      }
      if (source === el.id) {
        setSource(null);
        return;
      }
      onConnect(source, el.id);
      setSource(null);
      setMode("inspect");
      return;
    }
    onInspect(el);
  };
  const inspectFlow=(r:Relation)=>{
    setSelected(null);setSelectedFlow(r.id);setSource(null);setMode("inspect");onInspectRelation(r);
  };
  const selectedElement = elements.find((e) => e.id === selected);
  const visible = visibleAceFlows(relationships,endpoints).filter(
    (r) =>
      relationshipFilter === "all" ||
      (relationshipFilter === "selected" &&
        (r.source === selected || r.target === selected)),
  );
  const [paletteQuery,PQ]=useState("");
  const [dropTarget,DT]=useState("");
  function payload(e:React.DragEvent,kind:string,value:string){e.dataTransfer.setData("application/x-zeno",JSON.stringify({kind,value}));e.dataTransfer.effectAllowed=kind==="move"?"move":"copy";}
  function acceptDrop(e:React.DragEvent,domain:string,group=""){
    if(!editable)return;e.preventDefault();e.stopPropagation();DT("");
    try{const {kind,value}=JSON.parse(e.dataTransfer.getData("application/x-zeno"));
      if(kind==="type"&&types.includes(value))onAdd(domain,group,value);
      if(kind==="sid")onLink(domain,group,value);
      if(kind==="move")onMove?.(value,domain,group);
    }catch{}
  }
  function dropProps(domain:string,group=""){return editable?{onDragOver:(e:React.DragEvent)=>{e.preventDefault();e.stopPropagation();DT(domain+group)},onDragLeave:()=>DT(""),onDrop:(e:React.DragEvent)=>acceptDrop(e,domain,group)}:{}}
  function domainCard(domain: string, subdomains: string[] = []) {
    const items = elements.filter((e) => e.domain === domain).sort((a,b)=>(model.layouts["ace-order:"+scopeId]?.[a.id]?.x??99999)-(model.layouts["ace-order:"+scopeId]?.[b.id]?.x??99999)),
      physical = domainRepresentation(domain) === "Physical";
    const children=groups.filter(g=>g.domain===domain),inGroup=(el:ElementRecord,g:string)=>el.scopeContext?.[scopeId]?.subdomainId===g;
    const card=(el:ElementRecord)=>(
            <button
              key={el.id}
              draggable={layoutEditable}
              onDragStart={e=>{if(layoutEditable)payload(e,"move",el.id)}}
              onDragOver={e=>{if(layoutEditable)e.preventDefault()}}
              onDrop={e=>{if(!layoutEditable)return;try{const p=JSON.parse(e.dataTransfer.getData("application/x-zeno"));if(p.kind==="connect"&&editable){e.preventDefault();e.stopPropagation();if(p.value!==el.id)onConnect(p.value,el.id)}else if(p.kind==="move"){const from=elements.find(x=>x.id===p.value);if(from&&from.domain===el.domain&&(from.scopeContext?.[scopeId]?.subdomainId||"")===(el.scopeContext?.[scopeId]?.subdomainId||"")){e.preventDefault();e.stopPropagation();onReorder?.(from.id,el.id)}}}catch{}}}
              data-walk={mark?.has(el.id)}
              data-diw-element={el.id}
              className={"diw-element "+representation(el).toLowerCase()+(selected===el.id?" selected":"")+(source===el.id?" connection-source":"")}
              aria-pressed={selected===el.id}
              onClick={()=>select(el)}
              title={el.name+" · SID "+el.id+" · "+label(el.archimateType)+" · "+el.status}
            >
              <span className="diw-element-kind">{label(el.archimateType)}{el.scopeIds.length>1&&<span className="diw-shared">Shared</span>}</span>
              <strong>{el.name}</strong><span className="diw-sid">{el.id}</span><ObservationBadge model={model} id={el.id}/>
              {(el.scopeContext?.[scopeId]?.ports||el.scopeContext?.[scopeId]?.protocol)&&<span className="diw-local">{[el.scopeContext[scopeId].protocol,el.scopeContext[scopeId].ports].filter(Boolean).join(" · ")}</span>}
              <span className="diw-element-foot"><i className={el.status.toLowerCase()}/>{el.status}<span>{el.owner||"Owner not recorded"}</span></span>
              {editable&&<span className="diw-connect-handle" draggable onDragStart={e=>{e.stopPropagation();payload(e,"connect",el.id)}} title="Drag to another component to connect">↗ Connect</span>}
            </button>);
    return (
      <section
        key={domain}
        {...dropProps(domain)}
        data-domain={domain}
        data-parent-domain={DOMAIN_PARENTS[domain]}
        className={
          "diw-domain "+(dropTarget===domain?"diw-drop-active ":"") +
          (physical ? "physical" : "logical") +
          (subdomains.length ? " diw-parent-domain" : "")
        }
        aria-label={
          domain + (DOMAIN_PARENTS[domain] ? " subdomain" : " domain")
        }
      >
        <header className="diw-domain-head">
          <button
            className="diw-domain-title"
            title={"Capture an element in " + domain}
            onClick={() => onAdd(domain)}
            disabled={busy}
          >
            <span className="diw-domain-symbol">{physical ? "◇" : "◈"}</span>
            {domain}
            <span className="diw-count">{items.length}</span>
          </button>
          <button
            className="diw-add"
            aria-label={"Add element to " + domain}
            onClick={() => onAdd(domain)}
            disabled={busy}
          >
            +
          </button>
        </header>
        <div className="diw-elements">
          {items.filter(el=>!children.some(g=>inGroup(el,g.id))).map(card)}
          {children.map(g=><AceSubdomain key={g.id} group={g} count={items.filter(e=>inGroup(e,g.id)).length} collapsed={collapsed.includes(g.id)} dropHandlers={dropProps(domain,g.id)} active={dropTarget===domain+g.id}
            onToggle={()=>{setCollapsedByScope(prev=>toggleAceSubdomain(prev,scopeId,g.id));if(!collapsed.includes(g.id)&&source&&items.some(e=>e.id===source&&inGroup(e,g.id))){setSource(null);setMode("inspect")}}}>
            {items.filter(e=>inGroup(e,g.id)).map(card)}
            <div className="diw-domain-actions"><button disabled={busy} onClick={()=>onAdd(domain,g.id)}>+ Element</button><button disabled={busy} onClick={()=>onLink(domain,g.id)}>Link SID</button>{onGroup&&<button disabled={busy} onClick={()=>onGroup(domain,g.id)}>Rename</button>}</div>
          </AceSubdomain>)}
        </div>
        <div className="diw-domain-actions">
          <button onClick={() => onAdd(domain)} disabled={busy}>
            {items.length ? "Add element" : "Capture from source"}
          </button>
          <span>·</span>
          <button onClick={() => onLink(domain)} disabled={busy}>
            Link existing
          </button>
          {onGroup&&<button disabled={busy} onClick={()=>onGroup(domain)}>+ Sub-domain</button>}
        </div>
        {subdomains.length > 0 && (
          <div className="diw-subdomains" aria-label={domain + " subdomains"}>
            <div className="diw-subdomain-grid">
              {subdomains.map((child) => domainCard(child))}
            </div>
          </div>
        )}
      </section>
    );
  }
  return (
    <section className="diw-workspace" aria-label="Visual ACE canvas">
      <details className="ace-palette"><summary>Drag-and-drop palette · element types & existing SIDs</summary>
        <input placeholder="Search ArchiMate type or SID" value={paletteQuery} onChange={e=>PQ(e.target.value)}/>
        <div className="ace-palette-items">{types.filter(t=>t.toLowerCase().includes(paletteQuery.toLowerCase())).map(t=><button key={t} draggable={editable} onDragStart={e=>payload(e,"type",t)} title="Drag into a domain or use point-and-click capture" onClick={()=>onAdd("Applications","",t)}>{label(t)}</button>)}
        {model.elements.filter(r=>(r.name+" "+r.id).toLowerCase().includes(paletteQuery.toLowerCase())).slice(0,40).map(r=><button key={r.id} draggable={editable} onDragStart={e=>payload(e,"sid",r.id)} onClick={()=>onLink(r.domain,"",r.id)}>{r.name} · {r.id}</button>)}</div>
        {!editable&&<small>Start or resume a Firewalk to drag into the canvas.</small>}
      </details>
      <div className="diw-toolbar">
        <div className="diw-tools">
          <span className="diw-tool-label">ACE CANVAS</span>
          <button
            className={mode === "inspect" ? "active" : ""}
            onClick={() => {
              setMode("inspect");
              setSource(null);
            }}
          >
            Browse & inspect
          </button>
          <button
            className={mode === "connect" ? "active" : ""}
            onClick={() => {
              setMode("connect");
              setSource(null);
            }}
            disabled={elements.length < 2}
          >
            Connect elements
          </button>
          <button onClick={()=>onLink("Applications")} disabled={busy}>Insert existing SID</button>
          <button onClick={onReuseFlow} disabled={busy}>Reuse flow SID</button>
          <button onClick={onQuestion}>Add question</button>
          {onObservation&&<button onClick={onObservation} disabled={busy}>+ Observation</button>}
        </div>
        <div className="diw-zoom">
          <button
            aria-label="Zoom out canvas"
            onClick={() => setZoom(Math.max(0.05, zoom - 0.1))}
          >
            −
          </button>
          <span>{Math.round(zoom * 100)}%</span>
          <button
            aria-label="Zoom in canvas"
            onClick={() => setZoom(Math.min(1.4, zoom + 0.1))}
          >
            +
          </button>
          <button
            onClick={fit}
            aria-pressed={automatic}
            title="Fit canvas to available width"
          >
            Fit
          </button>
        </div>
      </div>
      <div
        className={
          "diw-instruction " + (mode === "connect" ? "connecting" : "")
        }
        role="status"
      >
        {mode === "connect"
          ? source
            ? `Now choose the target for “${elements.find((e) => e.id === source)?.name}”. Escape cancels.`
            : "Choose a source element, then a target. The relationship editor opens automatically."
          : "Click a domain to capture. Click an element or connection to inspect details; editing requires a Firewalk."}
        <div className="diw-legend">
          <span>
            <i className="logical" />
            Logical domain representation
          </span>
          <span>
            <i className="physical" />
            Physical domain representation
          </span>
        </div>
      </div>
      <div className="diw-relationship-controls">
        <label>
          Show connections{" "}
          <select
            aria-label="Worksheet connection visibility"
            value={relationshipFilter}
            onChange={(e) =>
              setRelationshipFilter(e.target.value as typeof relationshipFilter)
            }
          >
            <option value="all">All relationships</option>
            <option value="selected">Selected element only</option>
            <option value="none">Hide connections</option>
          </select>
        </label>
        <span>
          {elements.length} elements · {relationships.length} relationships ·{" "}
          {
            model.questions.filter(
              (q) => q.scopeId === scopeId && q.status === "Open",
            ).length
          }{" "}
          open questions
        </span>
      </div>
      <div
        className="diw-scroll"
        ref={scroll}
        onPointerDown={(e) => {
          if (
            (e.target as HTMLElement).closest("button,summary,select,input,a,.diw-edge")
          )
            return;
          const el = e.currentTarget;
          panning.current = {
            x: e.clientX,
            y: e.clientY,
            left: el.scrollLeft,
            top: el.scrollTop,
          };
          el.setPointerCapture(e.pointerId);
        }}
        onPointerMove={(e) => {
          const p = panning.current;
          if (p) {
            e.currentTarget.scrollLeft = p.left - (e.clientX - p.x);
            e.currentTarget.scrollTop = p.top - (e.clientY - p.y);
          }
        }}
        onPointerUp={() => (panning.current = null)}
        onPointerCancel={() => (panning.current = null)}
      >
        <div
          className="diw-zoom-space"
          style={{ width: size.width * zoom, height: size.height * zoom }}
        >
          <div
            ref={canvas}
            className="diw-canvas"
            style={{ transform: `scale(${zoom})`, transformOrigin: "top left" }}
          >
            <div className="diw-sheet-heading">
              <div>
                <span>ARCHITECTURAL CAPTURE & EXPLORATION</span>
                <h2>{scope.name}</h2>
                <p>
                  {scope.purpose ||
                    "Capture the domain elements and dependencies in this walkthrough."}
                </p>
              </div>
              <div className="diw-sheet-meta">
                <b>{model.engagement.name}</b>
                <span>Focus Area lead: {scope.owner || "Unassigned"}</span>
                <span>{scope.boundaries || "Boundaries not yet recorded"}</span>
              </div>
            </div>
            <div className="diw-body">
              <div className="diw-enterprise">
                <div className="diw-enterprise-label">
                  <span>Enterprise domain</span>
                  <div className="diw-enterprise-context">
                    <small>
                      Business context, operating model and enabling technology
                    </small>
                    <span className="diw-inline-legend">
                      <span className="logical-label">Logical Domain</span>
                      <span className="physical-label">Physical Domain</span>
                    </span>
                  </div>
                </div>
                {domainCard("Business value", [
                  "Financial value",
                  "Social impact",
                ])}
                {GROUPS.map((group) => (
                  <div
                    className={"diw-group " + group.className}
                    key={group.title}
                  >
                    <div className="diw-group-title">{group.title}</div>
                    <div className="diw-domain-grid">
                      {group.domains.map((domain) => domainCard(domain))}
                    </div>
                  </div>
                ))}
              </div>
              <aside className="diw-external">
                <div className="diw-enterprise-label">
                  <span>External parties & environment</span>
                  <small>Relationships beyond the scope boundary</small>
                </div>
                <div className="diw-external-grid">
                  {EXTERNAL.map((domain) => domainCard(domain))}
                </div>
              </aside>
            </div>
            {relationshipFilter !== "none" && (
              <svg
                className="diw-edges"
                width={size.width}
                height={size.height}
                aria-label="Worksheet relationships"
              >
                <defs>
                  <marker
                    id="diw-arrow"
                    markerWidth="9"
                    markerHeight="9"
                    refX="8"
                    refY="4"
                    orient="auto"
                  >
                    <path d="M0 0L8 4L0 8Z" fill="#7959a4" />
                  </marker>
                </defs>
                {visible.map((r, i) => {
                  const a = map[endpoints[r.source]],
                    b = map[endpoints[r.target]];
                  if (!a || !b) return null;
                  const dx = b.x + b.w / 2 - (a.x + a.w / 2),
                    dy = b.y + b.h / 2 - (a.y + a.h / 2),
                    horizontal = Math.abs(dx) > Math.abs(dy) * 0.7;
                  const parallel=visible.filter(other=>(endpoints[other.source]===endpoints[r.source]&&endpoints[other.target]===endpoints[r.target])||(endpoints[other.source]===endpoints[r.target]&&endpoints[other.target]===endpoints[r.source]));
                  const offset=(parallel.findIndex(other=>other.id===r.id)-(parallel.length-1)/2)*Math.min(28,(horizontal?Math.min(a.h,b.h):Math.min(a.w,b.w))*0.65/Math.max(1,parallel.length-1));
                  const ax = horizontal
                      ? a.x + (dx >= 0 ? a.w : 0)
                      : a.x + a.w / 2 + offset,
                    ay = horizontal ? a.y + a.h / 2 + offset : a.y + (dy >= 0 ? a.h : 0),
                    bx = horizontal ? b.x + (dx >= 0 ? 0 : b.w) : b.x + b.w / 2 + offset,
                    by = horizontal ? b.y + b.h / 2 + offset : b.y + (dy >= 0 ? 0 : b.h);
                  const bend = 45 + (i % 4) * 18;
                  const d = horizontal
                    ? `M${ax} ${ay} C${ax + (dx >= 0 ? bend : -bend)} ${ay},${bx - (dx >= 0 ? bend : -bend)} ${by},${bx} ${by}`
                    : `M${ax} ${ay} C${ax} ${ay + (dy >= 0 ? bend : -bend)},${bx} ${by - (dy >= 0 ? bend : -bend)},${bx} ${by}`;
                  const obs=observationCount(model,r.id);
                  const hot =
                    mark?.has(r.id) || selectedFlow===r.id ||
                    r.source === selected ||
                    r.target === selected;
                  return (
                    <g
                      key={r.id}
                      className={"diw-edge " + (hot ? "highlight" : "")}
                      data-diw-source-anchor={endpoints[r.source]}
                      data-diw-target-anchor={endpoints[r.target]}
                      onClick={() => inspectFlow(r)}
                      role="button"
                      tabIndex={0}
                      aria-label={"Inspect relationship " + r.name}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {e.preventDefault();inspectFlow(r);}
                      }}
                    >
                      <title>
                        {r.name + " · SID " + r.id + " · " + r.type +
                          (r.protocol ? " · " + r.protocol : "")+(r.destinationPort?" · port "+r.destinationPort:"")}
                      </title>
                      <path d={d} className="diw-edge-hit" />
                      <path
                        d={d}
                        className="diw-edge-line"
                        markerEnd={
                          r.type === "Association"
                            ? undefined
                            : "url(#diw-arrow)"
                        }
                      />
                      <g
                        transform={`translate(${(ax + bx) / 2},${(ay + by) / 2 - 10 - (i % 2) * 8})`}
                      >
                        <rect
                          x={
                            -Math.min(120, Math.max(55, r.id.length * 3.4 + 12))
                          }
                          y="-15"
                          width={Math.min(240,Math.max(110,r.id.length*6.8+24))}
                          height="32"
                          rx="12"
                        />
                        <text textAnchor="middle" y="-2">{r.type}{r.destinationPort?" · "+r.destinationPort:""}</text>
                        <text textAnchor="middle" y="10" style={{fontSize:9}}>{r.id}</text>
                        {obs.all>0&&<g><rect className={"obs-flow-bg "+(obs.high?"high":obs.open?"open":"resolved")} x="-34" y="19" width="68" height="15" rx="7"/><text className={"obs-flow-text "+(obs.high?"high":obs.open?"open":"resolved")} textAnchor="middle" y="29">{obs.label}</text></g>}
                      </g>
                    </g>
                  );
                })}
              </svg>
            )}
            <div className="diw-sheet-footer">
              <span>
                Domain colours follow the ACE canvas structure; architecture
                level is recorded separately.
              </span>
              <span>
                Click any connection label to review its evidence and
                verification question.
              </span>
            </div>
          </div>
        </div>
      </div>
      {selectedElement && (
        <div className="diw-selection-bar">
          <span>
            <b>{selectedElement.name}</b> · SID {selectedElement.id} ·{" "}
            {label(selectedElement.archimateType)} ·{" "}
            {selectedElement.scopeIds.length > 1
              ? "Shared across " +
                selectedElement.scopeIds.length +
                " Focus Areas"
              : selectedElement.domain}
          </span>
          <button
            onClick={() => {
              setMode("connect");
              setSource(selectedElement.id);
            }}
          >
            Connect from this element
          </button>
          <button onClick={() => onInspect(selectedElement)}>
            View details
          </button>
        </div>
      )}
    </section>
  );
}
