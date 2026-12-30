import {useState} from "react";
import type {Model,Entry,ElementRecord,ScopeContext,RetiredRecord} from "./types";
import {attachSid,detachSid,isElement,SidRecord} from "./SID";
import {observationStatus} from "./Observations";
import {isActiveEvidence} from "./types";
import "./evolution.css";
const unique=<T,>(v:T[])=>[...new Set(v)];
export const areasFor=(m:Model,w:string)=>m.scopes.filter(s=>s.workspace===w).map(s=>s.id);
export const workspaceRecords=(m:Model,w:string)=>[...m.elements,...m.relationships].filter(r=>r.scopeIds.some(s=>areasFor(m,w).includes(s)));
export const workspaceWalks=(m:Model,w:string)=>(m.entries||[]).filter(e=>e.kind==="Journal"&&areasFor(m,w).includes(e.area||""));
export const blockingWalks=(m:Model,w:string)=>workspaceWalks(m,w).filter(e=>["Active","Paused","Under review"].includes(e.status));
export const snapshotName=(entry:Entry)=>entry.name.replace(/^Baseline(?=\s|$)/i,"Snapshot");
export const formatVersion=(n:number)=>"v0."+String(n).padStart(2,"0");
export const nextSequence=(m:Model,w:string)=>Math.max(0,...(m.entries||[]).filter(e=>e.kind==="Synthesis"&&e.workspaceId===w).map(e=>e.sequence||0))+1;
export const workspaceObservations=(m:Model,w:string)=>{
 const ids=new Set([w,...areasFor(m,w),...workspaceRecords(m,w).map(r=>r.id),...workspaceWalks(m,w).map(e=>e.id),...(m.retired||[]).filter(r=>areasFor(m,w).includes(r.area)).map(r=>r.record.id)]);
 return (m.entries||[]).filter(e=>e.kind==="Observations"&&(e.originWorkspace===w||e.links.some(i=>ids.has(i))));
};
export function createSubdomain(m:Model,workspace:string,domain:string,name:string,id:string):Model{
 if(!name.trim())throw Error("Name the sub-domain.");
 if((m.subdomains||[]).some(s=>s.workspaceId===workspace&&s.domain===domain&&s.name.toLowerCase()===name.trim().toLowerCase()))throw Error("A sub-domain with that name exists.");
 return {...m,subdomains:[...(m.subdomains||[]),{id,workspaceId:workspace,domain,name:name.trim()}]};
}
export function groupElement(m:Model,r:ElementRecord,area:string,domain:string,subdomain:string,walk:string):ElementRecord{
 const ws=m.scopes.find(s=>s.id===area)?.workspace;
 if(subdomain&&!m.subdomains?.some(s=>s.id===subdomain&&s.workspaceId===ws&&s.domain===domain))throw Error("Invalid sub-domain.");
 if(domain!==r.domain&&r.scopeIds.length>1)throw Error("Reclassify shared components through explicit canonical editing; local grouping does not change the canonical domain.");
 const local={...r.scopeContext?.[area],subdomainId:subdomain};
 return attachSid({...r,domain},area,local,walk,[]);
}
export function removalImpact(m:Model,r:SidRecord,area:string){
 const flows=isElement(r)?m.relationships.filter(x=>x.scopeIds.includes(area)&&(x.source===r.id||x.target===r.id)):[];
 return {flows,other:r.scopeIds.filter(s=>s!==area),observations:(m.entries||[]).filter(e=>e.kind==="Observations"&&e.links.some(i=>i===r.id||flows.some(f=>f.id===i)))};
}
export function removeScoped(m:Model,id:string,area:string,reason:string,actor:string,walk:string,retire=false):Model{
 const next=structuredClone(m),r=[...next.elements,...next.relationships].find(x=>x.id===id);
 if(!r||!r.scopeIds.includes(area)||!reason.trim())throw Error("Select a record and a reason.");
 if(retire&&r.scopeIds.length!==1)throw Error("Remove references in other Focus Areas before retiring this shared SID.");
 const impact=removalImpact(m,r,area);
 const archive=(record:SidRecord)=>{
  const item:RetiredRecord={id:"RET-"+record.id,record:structuredClone(record),state:"Retired",reason,actor,area,walkId:walk,stamp:new Date().toISOString()};
  next.retired=[...(next.retired||[]).filter(a=>a.id!==item.id),item];
 };
 const ids=new Set([id,...impact.flows.map(x=>x.id)]);
 const detach=<T extends SidRecord>(rows:T[]):T[]=>rows.flatMap(x=>{
  if(!ids.has(x.id))return [x];
  const updated=detachSid(x,area);
  if(!updated.scopeIds.length){archive(x);return [];}return [updated];
 });
 next.elements=detach(next.elements);next.relationships=detach(next.relationships);
 return next;
}
export function recoverSid(m:Model,item:RetiredRecord,area:string,actor:string,walk:string):Model{
 if(item.state!=="Retired"||!m.scopes.some(s=>s.id===area)||workspaceRecords(m,m.scopes.find(s=>s.id===area)!.workspace!).some(r=>r.id===item.record.id))throw Error("The SID cannot be recovered.");
 const next=structuredClone(m),r=item.record;
 if([...next.elements,...next.relationships].some(x=>x.id===r.id))throw Error("SID is already active.");
 if(!isElement(r)&&![r.source,r.target].every(id=>next.elements.some(e=>e.id===id&&e.scopeIds.includes(area))))throw Error("Recover or reuse both endpoints in this Focus Area first.");
 const {scopeContext,scopeIds,evidenceIds,...data}=r;
 const ev=evidenceIds.filter(id=>m.evidence.some(e=>e.id===id&&isActiveEvidence(e)));
 const local={...scopeContext?.[area],evidenceIds:(scopeContext?.[area]?.evidenceIds||[]).filter(id=>ev.includes(id)),subdomainId:"",firewalkIds:[]};
 const restored=attachSid({...data,scopeIds:[],evidenceIds:ev} as SidRecord,area,local,walk,[]);
 if(isElement(restored))next.elements.push(restored);else next.relationships.push(restored);
 next.retired=(next.retired||[]).map(a=>a.id===item.id?{...a,state:"Recovered",recoveredBy:actor,recoveredIn:walk}:a);
 return next;
}
export function duplicatePairs(m:Model,w:string){
 const records=workspaceRecords(m,w),out:{a:SidRecord;b:SidRecord}[]=[];
 const key=(s:string)=>s.toLowerCase().replace(/[^a-z0-9]/g,"").replace(/application/g,"app").replace(/loadbalancer/g,"lb");
 for(let i=0;i<records.length;i++)for(let j=i+1;j<records.length;j++){
  const a=records[i],b=records[j];if(isElement(a)!==isElement(b))continue;
  if(isElement(a)&&isElement(b)?key(a.name)===key(b.name):!isElement(a)&&!isElement(b)&&a.source===b.source&&a.target===b.target&&a.type===b.type&&(a.destinationPort||"")===(b.destinationPort||"")&&(a.protocol||"")===(b.protocol||""))out.push({a,b});
 }return out;
}
export function mergeSids(m:Model,w:string,fromId:string,toId:string,reason:string,actor:string,synthesis:string):Model{
 const next=structuredClone(m),all=[...next.elements,...next.relationships],a=all.find(r=>r.id===fromId),b=all.find(r=>r.id===toId),areas=areasFor(m,w);
 if(!a||!b||a.id===b.id||isElement(a)!==isElement(b)||!reason.trim())throw Error("Choose distinct records and record the rationale.");
 if([...a.scopeIds,...b.scopeIds].some(s=>!areas.includes(s)))throw Error("Cross-workspace identities require separate coordination; do not merge here.");
 if(!isElement(a)&&!isElement(b)&&(a.source!==b.source||a.target!==b.target||a.type!==b.type||(a.sourcePort||"")!==(b.sourcePort||"")||(a.destinationPort||"")!==(b.destinationPort||"")||a.protocol!==b.protocol))throw Error("Distinct endpoints, protocol, type or ports cannot be merged.");
 const scopeContext:Record<string,ScopeContext>={...b.scopeContext};
 for(const [s,c] of Object.entries(a.scopeContext||{})){
  const d=scopeContext[s]||{};
  for(const k of ["ports","protocol","endpoint","notes","subdomainId"] as const)if(c[k]&&d[k]&&c[k]!==d[k])throw Error("Resolve conflicting Focus Area metadata before merging: "+k);
  scopeContext[s]={...c,...d,evidenceIds:unique([...(c.evidenceIds||[]),...(d.evidenceIds||[])]),firewalkIds:unique([...(c.firewalkIds||[]),...(d.firewalkIds||[])])};
 }
 const merged={...b,scopeIds:unique([...b.scopeIds,...a.scopeIds]),evidenceIds:unique([...b.evidenceIds,...a.evidenceIds]),scopeContext};
 if(isElement(a)&&isElement(merged)){
  // The selected retained SID is authoritative; conflicting original fields remain in the retirement record.
  next.elements=next.elements.filter(e=>e.id!==a.id).map(e=>e.id===b.id?merged:e);
  next.relationships=next.relationships.map(r=>({...r,source:r.source===a.id?b.id:r.source,target:r.target===a.id?b.id:r.target}));
  if(next.relationships.some(r=>r.source===r.target))throw Error("Merge would create a self-relationship; reconcile that flow first.");
 }else if(!isElement(merged))next.relationships=next.relationships.filter(r=>r.id!==a.id).map(r=>r.id===b.id?merged:r);
 next.questions=next.questions.map(q=>q.targetId===a.id?{...q,targetId:b.id}:q);
 next.entries=next.entries?.map(e=>e.kind==="Baselines"||e.kind==="Synthesis"||!e.links.includes(a.id)?e:{...e,links:unique([...e.links,b.id])});
 next.retired=[...(next.retired||[]).filter(r=>r.record.id!==a.id),{id:"RET-"+a.id,record:a,state:"Merged",aliasTo:b.id,reason,actor,area:a.scopeIds[0],walkId:synthesis,stamp:new Date().toISOString()}];
 return next;
}
export function RemovalPanel({model,record,area,busy,onSave,onCancel}:{model:Model;record:SidRecord;area:string;busy:boolean;onSave:(reason:string,retire:boolean)=>Promise<boolean>;onCancel:()=>void}){
 const [reason,R]=useState(""),[other,O]=useState(""),[retire,T]=useState(false),[saving,S]=useState(false);
 const impact=removalImpact(model,record,area);
 return <div className="evo-removal"><h3>Remove {record.name}</h3><p>{record.id} · {impact.flows.length} connected flow(s) affected · {impact.other.length} other Focus Area(s) · {impact.observations.length} linked observation(s)</p>{impact.flows.map(f=><small key={f.id}>{f.name} · {f.id}</small>)}<p>Historical evidence, observations and change history are retained. Last references are moved to the recoverable inventory.</p><label>Action<select value={retire?"retire":"remove"} onChange={e=>T(e.target.value==="retire")}><option value="remove">Remove from current Focus Area</option><option value="retire" disabled={impact.other.length>0}>Retire / invalidate SID</option></select></label><label>Reason<select value={reason} onChange={e=>R(e.target.value)}><option value="">Select reason…</option>{["Incorrect interpretation","Duplicate component","Outside scope","Superseded","Decommissioned","Relationship no longer valid","Other"].map(v=><option key={v}>{v}</option>)}</select></label>{reason==="Other"&&<input placeholder="Describe reason" value={other} onChange={e=>O(e.target.value)}/>}<div className="inline-actions"><button className="btn" onClick={onCancel}>Cancel</button><button className="btn danger" disabled={busy||saving||!reason||(reason==="Other"&&!other.trim())} onClick={async()=>{S(true);try{await onSave(reason==="Other"?other.trim():reason,retire)}finally{S(false)}}}>Confirm removal</button></div></div>
}
export function SynthesisPanel({model,workspace,actor,revision,busy,save,trace}:{model:Model;workspace:string;actor:string;revision:number;busy:boolean;save:(m:Model,s:string,syn?:string)=>Promise<boolean>;trace:(id:string)=>void}){
 const entries=model.entries||[],runs=entries.filter(e=>e.kind==="Synthesis"&&e.workspaceId===workspace),draft=runs.find(e=>e.status==="In review"),walks=workspaceWalks(model,workspace),blocked=blockingWalks(model,workspace),obs=workspaceObservations(model,workspace),open=obs.filter(e=>observationStatus(e)==="Open"),records=workspaceRecords(model,workspace),pairs=duplicatePairs(model,workspace);
 const [from,F]=useState(""),[to,T]=useState(""),[reason,R]=useState(""),[notes,N]=useState(""),[review,C]=useState<string[]>([]),[accept,A]=useState(false),[limitations,L]=useState<string[]>([]),[error,E]=useState(""),[saving,S]=useState(false);
 const checklist=["Identity and classification","Relationships and scope","Evidence and confidence","Observations and decisions"];
 const prior=(entries.filter(e=>e.kind==="Baselines"&&e.workspaceId===workspace).sort((a,b)=>(b.sequence||0)-(a.sequence||0)))[0];
 const completed=walks.filter(e=>e.status==="Completed"),newWalks=completed.filter(e=>!prior?.contributingWalks?.includes(e.id)||((e.endRev||0)>(prior?.revision||0)));
 const perform=async(fn:()=>Promise<boolean>)=>{E("");S(true);try{if(!await fn())E("Save was not accepted. Review the application error and retry.");}catch(e){E((e as Error).message)}finally{S(false)}};
 const entry=(id:string,kind:string,name:string,status:string,sequence:number):Entry=>({id,kind,name,status,sequence,workspaceId:workspace,owner:actor,date:new Date().toLocaleDateString("sv-SE"),revision,links:[workspace],notes:"",field:"",previous:""});
 const start=()=>perform(async()=>{const n=nextSequence(model,workspace),id="SYN-"+crypto.randomUUID().slice(0,10);const run={...entry(id,"Synthesis","Synthesis "+formatVersion(n),"In review",n),contributingWalks:completed.map(e=>e.id),links:[workspace,...completed.map(e=>e.id)],baseRevision:revision};return save({...model,entries:[...entries,run]},"Start synthesis "+formatVersion(n))});
 const finish=()=>perform(async()=>{
  if(!draft||review.length!==checklist.length||!notes.trim())throw Error("Complete the review checklist and record the synthesis summary.");
  if(accept&&open.some(e=>!limitations.includes(e.id)))throw Error("Accept every remaining open observation as a documented limitation, or create a working snapshot.");
  const id="BASE-"+crypto.randomUUID().slice(0,10),n=draft.sequence!,now=completed.map(e=>e.id);
  const result:Entry={...draft,status:"Complete",notes,reviewItems:review,contributingWalks:now,links:unique([...draft.links,...now,...obs.map(e=>e.id)]),endRev:revision,limitationIds:limitations};
  const baseline:Entry={...entry(id,"Baselines","Baseline "+formatVersion(n),accept?"Accepted":"Working",n),synthesisId:draft.id,contributingWalks:now,previous:prior?.id||"",notes,links:[workspace,draft.id,...now,...obs.map(e=>e.id)],limitationIds:limitations,openObservationIds:open.map(e=>e.id)};
  const ok=await save({...model,entries:[...entries.map(e=>e.id===draft.id?result:e),baseline]},"Publish "+baseline.name,draft.id);
  if(ok){N("");C([]);L([]);A(false);}return ok;
 });
 return <section className="panel evo-panel"><div className="evo-header"><div><h2>Workspace synthesis</h2><p>Reconcile the cumulative model before creating an immutable snapshot.</p></div><button className="btn primary" disabled={busy||saving||!!draft||!!blocked.length||!completed.length} onClick={start}>Start synthesis</button></div>
 <div className="evo-metrics">{[["Completed Firewalks",completed.length],["New / revised Firewalks",newWalks.length],["Canonical records",records.length],["Potential matches",pairs.length],["Open observations",open.length]].map(([k,v])=><div key={k}><strong>{v}</strong><small>{k}</small></div>)}</div>
 {blocked.length>0&&<p className="evo-warning">Complete or close active/paused Firewalks before synthesis: {blocked.map(e=>e.name+" · "+e.owner).join(", ")}</p>}
 {!completed.length&&<p>Complete a Firewalk first.</p>}
 {draft&&<><h3>{draft.name} · In review</h3><p>Reconciliation changes are attributed to {draft.id}. No automatic merge is performed.</p>
 <details open><summary>Potential duplicates · {pairs.length}</summary>{pairs.map(({a,b})=><div className="evo-pair" key={a.id+b.id}><span>{a.name} · {a.id} / {b.name} · {b.id}</span><button className="btn" onClick={()=>{F(a.id);T(b.id);R("")}}>Compare</button></div>)}
 <div className="evo-fields"><label>Retire duplicate SID<select value={from} onChange={e=>F(e.target.value)}><option value="">Select…</option>{records.map(r=><option key={r.id} value={r.id}>{r.name} · {r.id}</option>)}</select></label><label>Retain canonical SID<select value={to} onChange={e=>T(e.target.value)}><option value="">Select…</option>{records.map(r=><option key={r.id} value={r.id}>{r.name} · {r.id}</option>)}</select></label></div>
 {from&&to&&<div className="evo-compare">{[from,to].map(id=><pre key={id}>{JSON.stringify(records.find(r=>r.id===id),null,2)}</pre>)}</div>}
 <label>Identity decision and rationale<input value={reason} onChange={e=>R(e.target.value)} placeholder="Why are these the same identity? Retained canonical fields prevail."/></label>
 <button className="btn" disabled={busy||saving||!!blocked.length||!from||!to||from===to||!reason.trim()} onClick={()=>perform(async()=>{const next=mergeSids(model,workspace,from,to,reason,actor,draft.id);const ok=await save(next,"Synthesis merge "+from+" into "+to,draft.id);if(ok){F("");T("");R("");C([]);}return ok})}>Confirm merge</button></details>
 <details open><summary>Observation and evidence review · {open.length} open</summary>{obs.map(e=><div className="evo-pair" key={e.id}><span>{observationStatus(e)} · {e.name}<small>{e.id} · {e.priority||"Unassessed"} · {e.links.filter(id=>model.evidence.some(v=>v.id===id)).length} sources</small></span><button className="text-btn" onClick={()=>trace(e.id)}>Trace</button>{observationStatus(e)==="Open"&&<label><input type="checkbox" checked={limitations.includes(e.id)} onChange={v=>L(v.target.checked?unique([...limitations,e.id]):limitations.filter(id=>id!==e.id))}/>Accept limitation</label>}</div>)}
 <p>Review observations in the Observations Register. Open observations may remain in a working snapshot.</p><h4>Linked evidence sources</h4>{model.evidence.filter(e=>records.some(r=>r.evidenceIds.includes(e.id))||obs.some(o=>o.links.includes(e.id))).map(e=><div className="evo-pair" key={e.id}><span>{e.name} · {e.lifecycle||"Active"}</span><button className="text-btn" onClick={()=>trace(e.id)}>Trace source</button></div>)}<h4>Records requiring source or owner review</h4>{records.filter(r=>!r.evidenceIds.length||(isElement(r)&&!r.owner.trim())||r.status==="Uncertain").map(r=><div className="evo-pair" key={r.id}><span>{r.name} · {r.id} · {[!r.evidenceIds.length?"No source":"",isElement(r)&&!r.owner.trim()?"No owner":"",r.status==="Uncertain"?"Uncertain":""].filter(Boolean).join(" · ")}</span><button className="text-btn" onClick={()=>trace(r.id)}>Trace</button></div>)}</details>
 <div className="evo-fields">{checklist.map(v=><label key={v} className="evo-check"><input type="checkbox" checked={review.includes(v)} onChange={e=>C(e.target.checked?[...review,v]:review.filter(i=>i!==v))}/>{v} reviewed</label>)}</div>
 <label>Synthesis summary / limitations rationale<textarea value={notes} onChange={e=>N(e.target.value)} rows={4} placeholder="Record what was reconciled, what remains unknown, and why this snapshot is appropriate."/></label>
 <label className="evo-check"><input type="checkbox" checked={accept} onChange={e=>A(e.target.checked)}/>Accepted assessment snapshot (otherwise working)</label>
 <button className="btn primary" disabled={busy||saving||!!blocked.length||review.length!==checklist.length||!notes.trim()||(accept&&open.some(e=>!limitations.includes(e.id)))} onClick={finish}>Publish snapshot {formatVersion(draft.sequence!)}</button></>}
 {error&&<p role="alert" className="evo-warning">{error}</p>}
 <h3>Synthesis history</h3>{runs.map(e=><article key={e.id}><strong>{e.name} · {e.status}</strong><p>{e.owner} · {e.date} · {e.contributingWalks?.length||0} Firewalks</p><p>{e.notes}</p><button className="text-btn" onClick={()=>trace(e.id)}>Trace record</button></article>)}
 </section>
}
export function BaselinePanel({model,workspace,load}:{model:Model;workspace:string;load:(entry:Entry)=>Promise<void>}){
 const rows=(model.entries||[]).filter(e=>e.kind==="Baselines"&&(!e.workspaceId||e.workspaceId===workspace)).sort((a,b)=>b.revision-a.revision);
 const [a,A]=useState(""),[b,B]=useState(""),[diff,D]=useState<{id:string;change:string;name:string}[]>([]),[error,E]=useState("");
 async function compare(){try{
  const get=async(id:string)=>{if(!id)return model;const r=await fetch("/api/snapshot/"+rows.find(e=>e.id===id)!.revision);if(!r.ok)throw Error("Cannot load snapshot");return await r.json() as Model};
  const [left,right]=await Promise.all([get(a),get(b)]),map=(m:Model)=>new Map(workspaceRecords(m,workspace).map(r=>[r.id,r])),x=map(left),y=map(right);
  D(unique([...x.keys(),...y.keys()]).flatMap(id=>JSON.stringify(x.get(id))===JSON.stringify(y.get(id))?[]:[{id,change:!x.has(id)?"Added":!y.has(id)?"Removed":"Changed",name:(y.get(id)||x.get(id))!.name}]));E("");
 }catch(e){E((e as Error).message)}}
 return <section className="panel evo-panel"><h2>Versioned snapshots</h2><p>Publish new snapshots through Synthesis. Older engagement-wide snapshots remain available as legacy records.</p>{rows.map(e=><article key={e.id}><strong>{snapshotName(e)} · {e.status}</strong><p>{e.workspaceId?"Workspace snapshot":"Legacy engagement snapshot"} · r{e.revision} · {e.owner} · {e.date}</p><p>{e.notes}</p><small>{e.openObservationIds?.length||0} open observations at publication · {e.limitationIds?.length||0} acknowledged limitations</small><div className="inline-actions"><button className="btn" onClick={()=>load(e)}>View architecture</button><a href={"/api/snapshot/"+e.revision} className="export-link">Snapshot JSON</a></div></article>)}{!rows.length&&<p>No snapshot published yet.</p>}
 <h3>Compare snapshot versions</h3><div className="evo-fields">{[[a,A],[b,B]].map(([v,set],i)=><label key={i}>{i?"To":"From"}<select value={v as string} onChange={e=>(set as (s:string)=>void)(e.target.value)}><option value="">Live model</option>{rows.map(r=><option key={r.id} value={r.id}>{snapshotName(r)}</option>)}</select></label>)}</div><button className="btn" onClick={compare}>Compare</button>{error&&<p role="alert">{error}</p>}<div className="table-wrap"><table><thead><tr><th>Change</th><th>SID</th><th>Record</th></tr></thead><tbody>{diff.map(d=><tr key={d.id}><td>{d.change}</td><td>{d.id}</td><td>{d.name}</td></tr>)}</tbody></table></div>
 </section>
}
