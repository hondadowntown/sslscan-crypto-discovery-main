import {useState} from "react";
import type {Model,ElementRecord,Relation,ScopeContext} from "./types";
import {isActiveEvidence,evidenceLabel} from "./types";
import "./sid.css";
export type SidRecord = ElementRecord | Relation;
export type SidKind = "element"|"relationship";
const unique = (ids:string[])=>[...new Set(ids)];
export const isElement = (r:SidRecord):r is ElementRecord=>"archimateType" in r;
export function attachSid<T extends SidRecord>(r:T,area:string,context:ScopeContext,walkId:string,evidenceIds:string[]):T {
  const current=r.scopeContext?.[area]||{};
  const localEvidence=unique([...(context.evidenceIds||[]),...evidenceIds]);
  return {...r,scopeIds:unique([...r.scopeIds,area]),evidenceIds:unique([...r.evidenceIds,...localEvidence]),
    scopeContext:{...r.scopeContext,[area]:{...current,...context,evidenceIds:localEvidence,firewalkIds:unique([...(current.firewalkIds||[]),...(walkId?[walkId]:[])])}}};
}
export function detachSid<T extends SidRecord>(r:T,area:string):T {
  const scopeContext={...r.scopeContext};delete scopeContext[area];
  return {...r,scopeIds:r.scopeIds.filter(s=>s!==area),...(r.scopeContext?{scopeContext}: {})};
}
export function canonicalChanged(a:SidRecord,b:SidRecord) {
  const clean=(r:SidRecord)=>{const {scopeContext,scopeIds,evidenceIds,...rest}=r;if("domainSide" in rest)delete rest.domainSide;return rest;};
  return JSON.stringify(clean(a))!==JSON.stringify(clean(b));
}
export function sidSearch(m:Model,r:SidRecord,q:string){
  const scopes=m.scopes.filter(s=>r.scopeIds.includes(s.id));
  const workspaces=m.workspaces?.filter(w=>scopes.some(s=>s.workspace===w.id))||[];
  const ends=isElement(r)?[]:m.elements.filter(e=>e.id===r.source||e.id===r.target);
  const hay=[r.id,r.name,JSON.stringify(r),...scopes.map(s=>s.name),...workspaces.map(w=>w.name),...ends.map(e=>e.name+" "+e.id)].join(" ").toLowerCase();
  return q.trim().toLowerCase().split(/\s+/).every(t=>hay.includes(t));
}
export function SidCopy({id}:{id:string}){
  const [copied,setCopied]=useState(false);
  const copyId=async()=>{
    try{await navigator.clipboard.writeText(id);setCopied(true);setTimeout(()=>setCopied(false),1500);}
    catch{window.prompt("Copy stable ID",id);}
  };
  return <div className="sid-copy"><span>SID</span><code>{id}</code><button className="btn" type="button" aria-label={"Copy SID "+id} onClick={copyId}>{copied?"Copied":"Copy"}</button></div>;
}
export function ScopeDetails({value,onChange,evidence,element,scopeName}:{
  value:ScopeContext;onChange:(c:ScopeContext)=>void;evidence:Model["evidence"];element:boolean;scopeName?:string;
}){
  const set=(k:keyof ScopeContext,v:string)=>onChange({...value,[k]:v});
  const [search,setSearch]=useState("");
  const ids=value.evidenceIds||[];
  const sources=evidence.filter(e=>(isActiveEvidence(e)||ids.includes(e.id))&&evidenceLabel(e).toLowerCase().includes(search.toLowerCase()));
  return <section className="sid-context">
    <h3>Focus Area details{scopeName?" · "+scopeName:""}</h3>
    <p>Local context only. Does not change the shared identity.</p>
    {element&&<div className="form-grid">
      <label className="field"><span>Observed port(s)</span><input value={value.ports||""} onChange={e=>set("ports",e.target.value)} placeholder="e.g. 443, 8443"/></label>
      <label className="field"><span>Protocol / mechanism</span><input value={value.protocol||""} onChange={e=>set("protocol",e.target.value)} placeholder="e.g. HTTPS, mTLS"/></label>
      <label className="field span2"><span>Interface / endpoint (optional)</span><input value={value.endpoint||""} onChange={e=>set("endpoint",e.target.value)} placeholder="e.g. api.spectropay.example"/></label>
    </div>}
    <label className="field"><span>Context / logical metadata</span><textarea rows={2} value={value.notes||""} onChange={e=>set("notes",e.target.value)} placeholder="Role, configuration or other local findings"/></label>
    <details className="sid-sources"><summary>Supporting evidence for this Focus Area · {ids.length}</summary>
      <input aria-label="Search supporting evidence" placeholder="Search evidence" value={search} onChange={e=>setSearch(e.target.value)}/>
      <div>{sources.map(e=><label key={e.id}><input type="checkbox" checked={ids.includes(e.id)} onChange={v=>onChange({...value,evidenceIds:v.target.checked?unique([...ids,e.id]):ids.filter(i=>i!==e.id)})}/>{evidenceLabel(e)}</label>)}
      {!sources.length&&<p>No matching active evidence.</p>}</div>
    </details>
    {!!value.firewalkIds?.length&&<p className="sid-provenance">{value.firewalkIds.length} contributing Firewalk{value.firewalkIds.length===1?"":"s"}</p>}
  </section>;
}
export function SidPicker({model:m,scopeId,initialKind="element",initialSearch="",onInsert,onCreate}:{
  model:Model;scopeId:string;initialKind?:SidKind;initialSearch?:string;
  onInsert:(r:SidRecord,context:ScopeContext)=>Promise<boolean>;onCreate?:(kind:SidKind)=>void;
}){
  const [kind,K]=useState(initialKind),[q,Q]=useState(initialSearch),[picked,P]=useState<SidRecord>(),[context,C]=useState<ScopeContext>({}),[saving,S]=useState(false);
  const options=(kind==="element"?m.elements:m.relationships).filter(r=>sidSearch(m,r,q));
  const scope=m.scopes.find(s=>s.id===scopeId);
  const titles=(r:SidRecord)=>m.scopes.filter(s=>r.scopeIds.includes(s.id)).map(s=>{
    const w=m.workspaces?.find(w=>w.id===s.workspace);return (w?w.name+" / ":"")+s.name;
  }).join(" · ");
  const [limit,L]=useState(60);
  return <div className="sid-picker">
    <div className="sid-tabs">{(["element","relationship"] as SidKind[]).map(v=><button className="btn" type="button" key={v} aria-pressed={kind===v} onClick={()=>{K(v);P(undefined);L(60);}}>{v==="element"?"Components":"Flows / relationships"}</button>)}</div>
    <label className="field"><span>Search by SID, name, type, workspace, endpoint or metadata</span><input autoFocus value={q} onChange={e=>{Q(e.target.value);P(undefined);L(60);}} placeholder="Search architectural inventory"/></label>
    <div className="sid-results" aria-label="Matching stable identities">
      {options.slice(0,limit).map(r=><button type="button" key={r.id} aria-pressed={picked?.id===r.id} className="sid-result" onClick={()=>{P(r);C({...r.scopeContext?.[scopeId],evidenceIds:[...(r.scopeContext?.[scopeId]?.evidenceIds||[])]});}}>
        <span><strong>{r.name||(!isElement(r)?r.type:r.archimateType)}</strong><code>{r.id}</code></span>
        <small>{isElement(r)?r.archimateType+" · "+r.environment:m.elements.find(e=>e.id===r.source)?.name+" → "+m.elements.find(e=>e.id===r.target)?.name+(r.destinationPort?" · port "+r.destinationPort:"")}</small>
        <small>{r.scopeIds.includes(scopeId)?"Already in this Focus Area · ":""}{titles(r)}</small>
      </button>)}
      {!options.length&&<p className="sid-empty">No matching identities.</p>}
    </div>
    {options.length>limit&&<button type="button" className="btn" onClick={()=>L(limit+60)}>Show more ({options.length-limit})</button>}
    {picked&&<>
      <SidCopy id={picked.id}/>
      {!isElement(picked)&&<p className="hint">Reusing a flow also inserts its existing source and target if needed. Create a new flow if the connection or port differs.</p>}
      <ScopeDetails value={context} onChange={C} evidence={m.evidence} element={isElement(picked)} scopeName={scope?.name}/>
      <button className="btn primary" type="button" disabled={saving} onClick={async()=>{S(true);try{await onInsert(picked,context);}finally{S(false);}}}>{saving?"Saving…":picked.scopeIds.includes(scopeId)?"Record in this Firewalk":"Insert existing SID"}</button>
    </>}
    {onCreate&&<button className="btn" type="button" disabled={saving} onClick={()=>onCreate(kind)}>Create new instead</button>}
  </div>;
}
