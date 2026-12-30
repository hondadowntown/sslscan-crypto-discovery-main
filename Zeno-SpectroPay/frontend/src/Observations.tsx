import {useState} from "react";
import type {Entry,Model} from "./types";
import {evidenceLabel,isActiveEvidence} from "./types";
import "./observations.css";

export const observationStates=["Open","Confirmed","Decision","Dismissed","Superseded"];
export const observationReasons=["Not yet verified","Awaiting client evidence","Awaiting stakeholder clarification","Requires technical validation","Conflicting evidence","Requires another Firewalk","Requires architectural reconciliation","Insufficient information","Other"];
export const observationPriorities=["Unassessed","Low","Medium","High","Critical"];
export const observationCategories=["General","Cryptographic uncertainty","Architecture discrepancy","Evidence gap","Scope or dependency","Risk or control concern","Other"];
export function observationStatus(e:Entry){
 return observationStates.includes(e.status)?e.status:e.status==="Verified"?"Confirmed":"Open";
}
export function observationConfidence(e:Entry){
 return e.confidence||(["Declared","Inferred","Conflicting","Verified"].includes(e.status)?e.status:"Unassessed");
}
export function observationsFor(m:Model,id:string){
 return (m.entries||[]).filter(e=>e.kind==="Observations"&&e.links.includes(id));
}
export function observationCount(m:Model,id:string){
 const all=observationsFor(m,id),open=all.filter(e=>observationStatus(e)==="Open");
 return {all:all.length,open:open.length,high:open.some(e=>["High","Critical"].includes(e.priority||"")),label:open.length?open.length+" open":all.length?all.length+" resolved":""};
}
export function newObservation(m:Model,area:string,actor:string,revision:number,firewalk?:Entry,target?:string,id="OBS-"+crypto.randomUUID().slice(0,10)):Entry{
 const workspace=m.scopes.find(s=>s.id===area)?.workspace;
 const now=new Date();
 return {id,kind:"Observations",name:"",date:now.toLocaleDateString("sv-SE"),owner:actor,status:"Open",notes:"",field:"",previous:"",revision,
  links:[...new Set([workspace,area,firewalk?.id,target].filter((v):v is string=>!!v))],
  originArea:area,originWorkspace:workspace,originFirewalk:firewalk?.id||"",recordedBy:actor,recordedAt:now.toISOString(),
  firewalkIds:firewalk?[firewalk.id]:[],category:"General",priority:"Unassessed",reasonOpen:"Not yet verified",confidence:"Unassessed"};
}
export function prepareObservation(m:Model,draft:Entry,area:string,actor:string,firewalk?:Entry):Entry{
 const old=m.entries?.find(e=>e.id===draft.id);
 const status=observationStatus(draft);
 const linkedHere=!!firewalk&&firewalk.kind==="Journal"&&firewalk.status==="Active"&&firewalk.area===area&&firewalk.owner===actor;
 const workspace=m.scopes.find(s=>s.id===area)?.workspace;
 const links=[...new Set([...(old?.links||[]),...draft.links,...(linkedHere?[area,workspace||"",firewalk!.id]:[])].filter(Boolean))];
 return {...draft,name:draft.name.trim(),status,confidence:observationConfidence(draft),priority:draft.priority||"Unassessed",category:draft.category||"General",reasonOpen:status==="Open"?(draft.reasonOpen||"Not yet verified"):"",
 links,firewalkIds:[...new Set([...(old?.firewalkIds||[]),...(draft.firewalkIds||[]),...(linkedHere?[firewalk!.id]:[])])]};
}
export function ObservationBadge({model,id}:{model:Model;id:string}){
 const c=observationCount(model,id);
 return c.all?<span className={"obs-count "+(c.high?"high":c.open?"open":"resolved")} title={c.label+" observation(s)"}>{c.label}</span>:null;
}
function names(m:Model){
 return [...(m.workspaces||[]),...m.scopes,...m.elements,...m.relationships,...m.evidence,...(m.entries||[])];
}
export function ObservationSummary({entry,model}:{entry:Entry;model:Model}){
 const status=observationStatus(entry),objects=names(model);
 const label=(id:string)=>objects.find(x=>x.id===id)?.name||id;
 const walks=entry.firewalkIds||entry.links.filter(id=>model.entries?.some(e=>e.id===id&&e.kind==="Journal"));
 return <div className="obs-summary">
  <div className="obs-meta"><span className={"obs-count "+(status==="Open"?(["High","Critical"].includes(entry.priority||"")?"high":"open"):"resolved")}>{status}</span><span>{entry.priority||"Unassessed"} priority</span><span>{entry.id}</span></div>
  <strong>{entry.name}</strong>
  <small>{entry.category==="Other"?entry.categoryOther||"Other":entry.category||"General"} · Evidence confidence: {observationConfidence(entry)} · {entry.owner||"Unassigned"}</small>
  {status==="Open"&&<small>Open: {entry.reasonOpen||"Not yet verified"}{entry.reasonOther?" · "+entry.reasonOther:""}</small>}
  {entry.notes&&<p>{entry.notes}</p>}
  {entry.field&&<small>Source location: {entry.field}</small>}
  {entry.originFirewalk&&<small>Origin: {label(entry.originFirewalk)} · {entry.originFirewalk}</small>}
  {walks.length>0&&<small>Firewalks: {walks.map(id=>label(id)+" ("+id+")").join(", ")}</small>}
  <small>{entry.recordedAt?new Date(entry.recordedAt).toLocaleString():entry.date} · {entry.recordedBy||entry.owner||"Recorder not known"}</small>
 </div>;
}
export function ObservationForm({initial,model,firewalk,area,actor,busy,onSave,onCancel,compact=false}:{initial:Entry;model:Model;firewalk?:Entry;area:string;actor:string;busy?:boolean;onSave:(entry:Entry)=>Promise<boolean>;onCancel:()=>void;compact?:boolean}){
 const [draft,set]=useState<Entry>({...initial,status:observationStatus(initial),confidence:observationConfidence(initial)});
 const [saving,S]=useState(false),[error,E]=useState(""),[query,Q]=useState("");
 const update=(key:keyof Entry,value:string)=>set(d=>({...d,[key]:value}));
 const locked=new Set(initial.links);
 const options=(key:keyof Entry,label:string,values:string[],fallback:string)=><label className="field"><span>{label}</span><select value={String(draft[key]||fallback)} onChange={e=>update(key,e.target.value)}>{values.map(v=><option key={v}>{v}</option>)}</select></label>;
 const linkSelect=(id:string,name:string)=><label key={id}><input type="checkbox" checked={draft.links.includes(id)} disabled={locked.has(id)} onChange={e=>set(d=>({...d,links:e.target.checked?[...d.links,id]:d.links.filter(v=>v!==id)}))}/>{name}</label>;
 const context=(draft.originArea||area),scope=model.scopes.find(s=>s.id===context),ws=model.workspaces?.find(w=>w.id===scope?.workspace);
 return <form className="obs-form" onSubmit={async e=>{
  e.preventDefault();if(!draft.name.trim()||saving||busy)return;
  if(draft.status==="Decision"&&!draft.notes.trim()){E("Record the decision rationale in Notes.");return;}
  E("");S(true);try{if(!await onSave(prepareObservation(model,draft,area,actor,firewalk)))E("Could not save. Your draft is retained.");}finally{S(false);}
 }}>
  <div className="obs-context">{ws?.name||"Workspace"} · {scope?.name||context}{firewalk&&<small>Recording in {firewalk.name} · {firewalk.id}</small>}{draft.links.filter(id=>[...model.elements,...model.relationships].some(r=>r.id===id)).map(id=><small key={id}>{names(model).find(x=>x.id===id)?.name} · {id}</small>)}</div>
  <label className="field"><span>Observation *</span><textarea autoFocus required rows={3} value={draft.name} onChange={e=>update("name",e.target.value)} placeholder="What did you observe or what needs verification?"/></label>
  <div className="obs-fields">
   {options("status","Status",observationStates,"Open")}
   {options("priority","Priority",observationPriorities,"Unassessed")}
   {options("category","Category",observationCategories,"General")}
   {options("confidence","Evidence confidence",["Unassessed","Declared","Inferred","Conflicting","Verified"],"Unassessed")}
   {draft.status==="Open"&&options("reasonOpen","Reason open",observationReasons,"Not yet verified")}
  </div>
  {draft.status==="Open"&&draft.reasonOpen==="Other"&&<label className="field"><span>Other reason</span><input value={draft.reasonOther||""} onChange={e=>update("reasonOther",e.target.value)}/></label>}
  {draft.category==="Other"&&<label className="field"><span>Other category</span><input value={draft.categoryOther||""} onChange={e=>update("categoryOther",e.target.value)}/></label>}
  <details className="obs-pick"><summary>Source evidence · {model.evidence.filter(e=>draft.links.includes(e.id)).length} selected (optional)</summary>
   <p>Only select sources relevant to this observation. Existing links are retained for traceability.</p>
   {model.evidence.filter(e=>isActiveEvidence(e)||draft.links.includes(e.id)).map(e=>linkSelect(e.id,evidenceLabel(e)+(firewalk?.links.includes(e.id)?" · Firewalk source":"")))}
   <label className="field"><span>Page, timestamp or section</span><input value={draft.field} onChange={e=>update("field",e.target.value)}/></label>
  </details>
  <details className="obs-pick"><summary>Additional links and assignment</summary>
   <label className="field"><span>Assigned consultant</span><select value={draft.owner} onChange={e=>update("owner",e.target.value)}><option value="">Unassigned</option>{[...new Set([...(model.people||[]),draft.owner].filter(Boolean))].map(p=><option key={p}>{p}</option>)}</select></label>
   <input placeholder="Find SID, stakeholder or related record" value={query} onChange={e=>Q(e.target.value)}/>
   {names(model).filter(x=>x.id!==draft.id&&!model.evidence.some(e=>e.id===x.id)&&!model.entries?.some(e=>e.id===x.id&&e.kind==="Journal")&&(draft.links.includes(x.id)||(query&& (x.name+" "+x.id).toLowerCase().includes(query.toLowerCase())))).map(x=>linkSelect(x.id,x.name+" · "+x.id))}
  </details>
  <label className="field"><span>Notes / rationale (optional)</span><textarea rows={compact?2:3} value={draft.notes} onChange={e=>update("notes",e.target.value)}/></label>
  {error&&<p role="alert">{error}</p>}
  <div className="inline-actions"><button type="button" className="btn" disabled={saving} onClick={onCancel}>Cancel</button><button className="btn primary" disabled={busy||saving||!draft.name.trim()}>{saving?"Saving…":"Save observation"}</button></div>
 </form>;
}
export function ObservationRegister({model,area,actor,revision,busy,commit,go}:{model:Model;area:string;actor:string;revision:number;busy:boolean;commit:(m:Model,s:string)=>Promise<boolean>;go:(id:string)=>void}){
 const [draft,D]=useState<Entry>(),[search,Q]=useState(""),[status,S]=useState(""),[priority,P]=useState(""),[reason,R]=useState(""),[owner,O]=useState(""),[link,L]=useState(""),[space,W]=useState(model.scopes.find(s=>s.id===area)?.workspace||"");
 const active=model.entries?.find(e=>e.kind==="Journal"&&e.status==="Active"&&e.owner===actor&&e.area===area);
 const rows=(model.entries||[]).filter(e=>e.kind==="Observations");
 const objects=names(model);
 const displayed=rows.filter(e=>(!space||e.originWorkspace===space||e.links.includes(space)||model.scopes.some(s=>s.workspace===space&&e.links.includes(s.id))||(!e.originWorkspace&&!model.scopes.some(s=>e.links.includes(s.id))))&&(!status||observationStatus(e)===status)&&(!priority||(e.priority||"Unassessed")===priority)&&(!reason||(observationStatus(e)==="Open"&&(e.reasonOpen||"Not yet verified")===reason))&&(!owner||e.owner===owner)&&(!link||e.links.includes(link))&&JSON.stringify([e,e.links.map(id=>objects.find(x=>x.id===id)?.name)]).toLowerCase().includes(search.toLowerCase())).sort((a,b)=>b.date.localeCompare(a.date));
 const relevant=(e:Entry)=>active&&(e.links.includes(area)||[...model.elements,...model.relationships].some(r=>e.links.includes(r.id)&&r.scopeIds.includes(area)))?active:undefined;
 return <section className="panel ace obs-register">
  <div className="acebar"><input placeholder="Search observations, SID or evidence" value={search} onChange={e=>Q(e.target.value)}/><button className="btn primary" disabled={busy} onClick={()=>D(newObservation(model,area,actor,revision,active))}>+ New observation</button></div>
  <div className="obs-fields obs-filters">
   <label>Workspace<select value={space} onChange={e=>W(e.target.value)}><option value="">Entire engagement</option>{model.workspaces?.map(w=><option value={w.id} key={w.id}>{w.name}</option>)}</select></label>
   <label>Status<select value={status} onChange={e=>S(e.target.value)}><option value="">All statuses</option>{observationStates.map(v=><option key={v}>{v}</option>)}</select></label>
   <label>Priority<select value={priority} onChange={e=>P(e.target.value)}><option value="">All priorities</option>{observationPriorities.map(v=><option key={v}>{v}</option>)}</select></label>
   <label>Reason open<select value={reason} onChange={e=>R(e.target.value)}><option value="">All reasons</option>{observationReasons.map(v=><option key={v}>{v}</option>)}</select></label>
   <label>Consultant<select value={owner} onChange={e=>O(e.target.value)}><option value="">All consultants</option>{[...new Set(rows.map(e=>e.owner).filter(Boolean))].map(v=><option key={v}>{v}</option>)}</select></label>
   <label>Linked record<select value={link} onChange={e=>L(e.target.value)}><option value="">All linked records</option>{objects.filter(o=>rows.some(r=>r.links.includes(o.id))).map(o=><option key={o.id} value={o.id}>{o.name} · {o.id}</option>)}</select></label>
  </div>
  {draft&&<ObservationForm key={draft.id} initial={draft} model={model} area={area} actor={actor} firewalk={relevant(draft)} busy={busy} onCancel={()=>D(undefined)} onSave={async saved=>{const ok=await commit({...model,entries:[...(model.entries||[]).filter(e=>e.id!==saved.id),saved]},"Observation: "+saved.name);if(ok)D(undefined);return ok;}}/>}
  <p>{displayed.length} observations · {displayed.filter(e=>observationStatus(e)==="Open").length} open</p>
  {!displayed.length&&<p>No matching observations.</p>}
  {displayed.map(e=><article key={e.id}><ObservationSummary entry={e} model={model}/><div>{e.links.map(id=><button className="text-btn" key={id} onClick={()=>go(id)}>{objects.find(x=>x.id===id)?.name||id}</button>)}</div><button className="btn" onClick={()=>D(e)}>Review / update</button> <button className="text-btn" onClick={()=>go(e.id)}>Trace history</button></article>)}
 </section>
}
