import { observationsFor, ObservationSummary } from "./Observations";
import React,{useState} from "react";
import type {Model,Entry} from "./types";
import type {SidRecord} from "./SID";
import {isElement,SidCopy} from "./SID";
import {evidenceLabel,isActiveEvidence} from "./types";
import {domainRepresentation} from "./diwDomains";
import "./inspector.css";
export type FirewalkChoice={id:string;name:string;evidenceIds:string[]};
export function inspectorFirewalks(model:Model,scopeId:string,actor:string,active?:Entry,contributing:string[]=[]):Entry[]{
 return (model.entries||[]).filter(x=>x.kind==="Journal"&&x.area===scopeId&&x.owner===actor&&(
   ["Paused","Planned","Completed"].includes(x.status)||(x.status==="Active"&&x.id===active?.id)
 )).sort((a,b)=>Number(b.id===active?.id)-Number(a.id===active?.id)||Number(contributing.includes(b.id))-Number(contributing.includes(a.id))||b.date.localeCompare(a.date));
}
export function planInspectorFirewalk(model:Model,scopeId:string,actor:string,selection:FirewalkChoice,revision:number,now:number,newId:string){
 const entries=model.entries||[];
 const active=entries.find(x=>x.kind==="Journal"&&x.owner===actor&&x.status==="Active");
 if(!model.scopes.some(s=>s.id===scopeId))throw Error("Choose an existing Focus Area.");
 if(active?.id===selection.id&&active.area===scopeId)return {next:null,firewalk:active,paused:undefined,reopened:false};
 const previous=inspectorFirewalks(model,scopeId,actor,active).find(x=>x.id===selection.id&&x.status!=="Active");
 if(selection.id!=="new"&&!previous)throw Error("Choose an available Firewalk in this Focus Area.");
 const elapsed=(x:Entry)=>(x.elapsed||0)+(x.status==="Active"&&x.since?Math.max(0,now-x.since):0);
 const firewalk:Entry=previous?{...previous,status:"Active",since:now,elapsed:elapsed(previous)}:{
   id:newId,kind:"Journal",name:selection.name.trim(),area:scopeId,owner:actor,status:"Active",date:new Date(now).toLocaleDateString("sv-SE"),
   links:[scopeId,...new Set(selection.evidenceIds.filter(id=>model.evidence.some(e=>e.id===id&&isActiveEvidence(e))))],
   revision:revision+1,started:now,since:now,elapsed:0,field:"",previous:"",notes:"",
 };
 if(!firewalk.name)throw Error("Enter an investigation objective.");
 if(!previous&&entries.some(e=>e.id===firewalk.id))throw Error("Duplicate Firewalk identifier.");
 const paused=active?{...active,status:"Paused",since:0,elapsed:elapsed(active)}:undefined;
 const nextEntries=entries.map(e=>e.id===paused?.id?paused:e.id===previous?.id?firewalk:e);
 if(!previous)nextEntries.push(firewalk);
 return {next:{...model,entries:nextEntries},firewalk,paused,reopened:previous?.status==="Completed"};
}

export function ModelInspector({record,model,scopeId,actor,active,contributing,readOnly,busy,error,onClose,onTrace,onContinue,onInspect,onObservation,onRemove}:{
 record:SidRecord;model:Model;scopeId:string;actor:string;active?:Entry;contributing:string[];
 readOnly:boolean;busy:boolean;error?:string;onClose:()=>void;onTrace?:()=>void;onContinue:(selection:FirewalkChoice)=>Promise<boolean>;onInspect:(r:SidRecord)=>void;onObservation?:(entry?:Entry)=>void;onRemove?:()=>void;
}){
 const element=isElement(record),inArea=record.scopeIds.includes(scopeId);
 const [choosing,Q]=useState(false);
 const [choice,C]=useState(active?.area===scopeId?active.id:"");
 const [name,N]=useState("Review "+(record.name||record.id));
 const [saving,S]=useState(false);
 const local=record.scopeContext?.[scopeId];
 const [sources,E]=useState<string[]>((local?.evidenceIds||(record.scopeIds.length===1?record.evidenceIds:[])).filter(id=>model.evidence.some(e=>e.id===id&&isActiveEvidence(e))));
 const walks=inspectorFirewalks(model,scopeId,actor,active,contributing);
 const nameOf=(id:string)=>model.elements.find(e=>e.id===id)?.name||id;
 const sourceRecord=!element?model.elements.find(e=>e.id===record.source):undefined;
 const targetRecord=!element?model.elements.find(e=>e.id===record.target):undefined;
 const fields: [string,string][] = element ? [
   ["Domain",record.domain],["Representation",domainRepresentation(record.domain)],["ArchiMate type",record.archimateType],
   ["Architecture level",record.level],["Owner",record.owner||"Unassigned"],["Environment",record.environment],
 ] : [
   ["Relationship type",record.type],["Declared protocol",record.protocol||"Not recorded"],
   ["Source port(s)",record.sourcePort||"Not recorded"],["Destination port(s)",record.destinationPort||"Not recorded"],["Information exchanged",record.data||"Not recorded"],
 ];
 const scopes=model.scopes.filter(s=>record.scopeIds.includes(s.id));
 const evidence=model.evidence.filter(e=>record.evidenceIds.includes(e.id));
 const canContinue=!!choice&&(choice==="new"?!!name.trim():walks.some(w=>w.id===choice));
 return <aside className="drawer model-inspector" aria-label={element?"Component details":"Flow details"}>
   <div className="inspector-heading">
     <div><span className="eyebrow">{element?"COMPONENT DETAILS":"FLOW DETAILS"}</span><h2>{record.name||record.id}</h2></div>
     <button className="icon-btn" type="button" aria-label="Close details" onClick={onClose}>×</button>
   </div>
   <span className={"badge "+record.status.toLowerCase()}>{record.status}</span>
   <SidCopy id={record.id}/>
   <section className="inspector-edit">
    {readOnly?<p>Historical or isolated view · read only. Return to the cumulative architecture to edit.</p>:!inArea?<p>Select a Focus Area containing this SID to edit it.</p>:!choosing?<>
      <button type="button" className="btn primary" disabled={busy} onClick={()=>Q(true)}>Edit {element?"component":"flow"}</button>
      <p>{active?.area===scopeId?"An active Firewalk is available. Confirm it before editing.":"Choose or start a Firewalk before editing."}</p>
    </>:<div>
      <h3>Choose a Firewalk</h3>
      <p>Edits will be attributed to the selected Firewalk in this Focus Area.</p>
      <label className="field"><span>Firewalk</span><select value={choice} onChange={e=>C(e.target.value)}>
        <option value="">Select a Firewalk…</option>
        {walks.map(w=><option key={w.id} value={w.id}>{w.name} · {w.status}{contributing.includes(w.id)?" · Previously contributed":""} · {w.id}</option>)}
        <option value="new">Start new Firewalk</option>
      </select></label>
      {active&&choice&&choice!==active.id&&<p className="inspector-warning">Your active Firewalk “{active.name}” will be paused before continuing.</p>}
      {choice==="new"&&<>
        <label className="field"><span>Investigation objective *</span><input value={name} onChange={e=>N(e.target.value)} placeholder="Review this component or connection"/></label>
        <details className="sid-sources"><summary>Source evidence · {sources.length} selected</summary><div>
          {model.evidence.filter(isActiveEvidence).map(e=><label key={e.id}><input type="checkbox" checked={sources.includes(e.id)} onChange={v=>E(v.target.checked?[...sources,e.id]:sources.filter(i=>i!==e.id))}/>{evidenceLabel(e)}</label>)}
          {!model.evidence.some(isActiveEvidence)&&<p>No active evidence available.</p>}
        </div></details>
      </>}
      {walks.find(w=>w.id===choice)?.status==="Completed"&&<p className="inspector-warning">This reopens the completed Firewalk; previous snapshots remain unchanged.</p>}
      {error&&<p role="alert" className="inspector-warning">{error}</p>}
      <div className="inline-actions">
        <button type="button" className="btn" disabled={saving} onClick={()=>Q(false)}>Cancel</button>
        <button type="button" className="btn primary" disabled={!canContinue||busy||saving} onClick={async()=>{
          S(true);try{const ok=await onContinue({id:choice,name:name.trim(),evidenceIds:sources});if(ok)Q(false);}finally{S(false);}
        }}>{saving?"Opening…":"Continue to edit"}</button>
      </div>
    </div>}
   </section>
   {onRemove&&<button type="button" className="btn" disabled={busy} onClick={onRemove}>Remove / retire</button>}
   <section className="inspector-block obs-inspector-list">
    <h3>Observations · {observationsFor(model,record.id).length}</h3>
    {onObservation?<button type="button" className="btn primary" disabled={busy} onClick={()=>onObservation()}>+ Observation</button>:!readOnly&&<p>Start or resume a Firewalk in this Focus Area to record or update an observation.</p>}
    {observationsFor(model,record.id).map(entry=><article key={entry.id}><ObservationSummary entry={entry} model={model}/>{onObservation&&<button type="button" className="btn" disabled={busy} onClick={()=>onObservation(entry)}>Review / update</button>}</article>)}
   </section>
   {!element&&<section className="inspector-block">
     <h3>Connected components</h3>
     <div className="inspector-ends">
       <span>From</span><button className="text-btn" disabled={!sourceRecord} onClick={()=>sourceRecord&&onInspect(sourceRecord)}>{nameOf(record.source)} · {record.source}</button>
       <span>To</span><button className="text-btn" disabled={!targetRecord} onClick={()=>targetRecord&&onInspect(targetRecord)}>{nameOf(record.target)} · {record.target}</button>
     </div>
   </section>}
   <dl>{fields.map(([k,v])=><React.Fragment key={k}><dt>{k}</dt><dd>{v}</dd></React.Fragment>)}</dl>
   {element&&record.description&&<p className="inspector-description">{record.description}</p>}
   {!element&&record.verification&&<section className="inspector-block"><h3>Verification needed</h3><p>{record.verification}</p></section>}
   {element&&Object.keys(record.attributes||{}).length>0&&<details className="inspector-block"><summary>Canonical attributes</summary><dl>{Object.entries(record.attributes).map(([k,v])=><React.Fragment key={k}><dt>{k}</dt><dd>{v}</dd></React.Fragment>)}</dl></details>}
   <section className="inspector-block"><h3>Focus Areas</h3>
    {scopes.map(s=><div key={s.id} className={"inspector-area "+(s.id===scopeId?"current":"")}>
      <strong>{s.name}</strong>{s.id===scopeId&&<span className="badge">Current</span>}
      {record.scopeContext?.[s.id]&&<><p>{[record.scopeContext[s.id].protocol,record.scopeContext[s.id].ports?"ports "+record.scopeContext[s.id].ports:"",record.scopeContext[s.id].endpoint,record.scopeContext[s.id].notes].filter(Boolean).join(" · ")||"Context recorded"}</p>
      <small>{record.scopeContext[s.id].firewalkIds?.length||0} contributing Firewalk(s) · {record.scopeContext[s.id].evidenceIds?.length||0} evidence record(s)</small></>}
    </div>)}
   </section>
   <section className="inspector-block"><h3>Evidence</h3>{evidence.length?evidence.map(e=><p key={e.id}>{evidenceLabel(e)}</p>):<p>No evidence linked.</p>}</section>
   {element&&model.relationships.some(r=>r.source===record.id||r.target===record.id)&&<details className="inspector-block"><summary>Connected flows</summary>
     {model.relationships.filter(r=>r.source===record.id||r.target===record.id).map(r=><button type="button" key={r.id} className="inspector-related" onClick={()=>onInspect(r)}>{r.name||r.type}<small>{r.id} · {r.protocol||r.type}{r.destinationPort?" "+r.destinationPort:""}</small></button>)}
   </details>}
   {onTrace&&<button type="button" className="btn" onClick={onTrace}>Trace sources and changes</button>}
 </aside>;
}
