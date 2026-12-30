import React, { useState } from "react";
import type { Model, Workspace, WorkspaceDefinition } from "./types";
import { evidenceLabel, isActiveEvidence } from "./types";
import "./workspace-define.css";

const kinds = ["Application", "Business service", "Infrastructure", "Shared service", "System of systems", "Other"];
const drivers = ["Business criticality", "Regulatory obligation", "Sensitive or long-lived data", "External exposure", "Cryptographic dependency", "Shared infrastructure dependency", "Existing risk findings", "Strategic importance", "Client nomination", "Other", "To be confirmed"];
const ratings = ["Unassessed", "Low", "Medium", "High", "Critical"];
const authorizations = ["Not recorded", "Proposed", "Authorised", "Deferred", "Rejected"];
const environments = ["Production", "Disaster recovery", "Development / test", "Other"];

export function emptyDefinition(): WorkspaceDefinition {
  return {
    drivers: [], otherDriver: "", criticality: "Unassessed", priority: "Unassessed",
    authorization: "Not recorded", authorizerId: "", authorizerName: "",
    authorizationDate: "", authorizationReference: "", analystNotes: "",
    otherKind: "", businessService: "", nominatedBy: "", regulatoryReference: "",
    environments: [], otherEnvironment: "", hosting: "Unknown", otherHosting: "",
    sensitivity: "Unassessed", confidentialityLifetime: "Unknown", exposure: "Unknown",
    cryptoDependency: "Unknown", migrationComplexity: "Unknown",
  };
}
function Choice({label, options, value, onChange, tone = false}: {
  label: string; options: string[]; value: string; onChange: (v:string)=>void; tone?: boolean;
}) {
  return <fieldset className="define-choice">
    <legend>{label}</legend>
    <div className="define-options" role="group" aria-label={label}>
      {options.map(option => <button type="button" key={option} aria-pressed={option===value}
        data-tone={tone ? option.toLowerCase() : undefined} onClick={() => onChange(option)}>{option}</button>)}
    </div>
  </fieldset>;
}
function Multi({label, options, values, onChange, labelFor=(v)=>v}: {
  label:string; options:string[]; values:string[]; onChange:(v:string[])=>void; labelFor?:(v:string)=>string;
}) {
  return <fieldset className="define-choice">
    <legend>{label}</legend>
    <div className="define-options" role="group" aria-label={label}>
      {options.map(option => <button type="button" key={option} aria-pressed={values.includes(option)}
        onClick={() => onChange(values.includes(option) ? values.filter(v=>v!==option) : [...values,option])}>
        {values.includes(option) ? "✓ " : ""}{labelFor(option)}
      </button>)}
    </div>
  </fieldset>;
}
function Dropdown({label, options, value, onChange}: {
  label:string; options:string[]; value:string; onChange:(v:string)=>void;
}) {
  return <label>{label}<select value={value} onChange={e=>onChange(e.target.value)}>
    {options.map(v=><option key={v}>{v}</option>)}</select></label>;
}

export function WorkspaceDefine({model: m, initial, busy = false, onCancel, onSave}: {
  model:Model; initial:Workspace; busy?:boolean; onCancel:()=>void; onSave:(w:Workspace)=>Promise<boolean>;
}) {
  const [draft, setDraft] = useState(() => ({
    ...structuredClone(initial), definition: {...emptyDefinition(), ...initial.definition},
    evidenceIds: [...(initial.evidenceIds || [])],
  }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const d = draft.definition;
  const stakeholders = (m.entries || []).filter(e=>e.kind==="Stakeholders");
  const [sourceQuery, findSource] = useState("");
  const assign = <K extends keyof WorkspaceDefinition>(key:K, value:WorkspaceDefinition[K]) =>
    setDraft(w=>({...w,definition:{...w.definition,[key]:value}}));
  const patch = (values:Partial<Workspace>) => setDraft(w=>({...w,...values} as typeof draft));
  const isNew = !(m.workspaces || []).some(w=>w.id===draft.id);
  const otherText = (label:string, field:"otherKind"|"otherDriver"|"otherEnvironment"|"otherHosting") =>
    <label>{label}<input value={d[field]} onChange={e=>assign(field,e.target.value)} /></label>;
  const submit = async (event:React.FormEvent) => {
    event.preventDefault();
    if (saving || busy) return;
    if (!draft.name.trim()) {setError("Enter the scoped system name.");return;}
    if (!d.drivers.length) {setError("Select at least one reason for inclusion, or To be confirmed.");return;}
    if ((draft.kind==="Other" && !d.otherKind.trim()) || (d.drivers.includes("Other") && !d.otherDriver.trim()) ||
        (d.environments.includes("Other") && !d.otherEnvironment.trim()) || (d.hosting==="Other" && !d.otherHosting.trim())) {
      setError("Describe the selected Other option.");return;
    }
    if (d.authorization === "Authorised" && (!d.authorizerName.trim() || !d.authorizationDate)) {
      setError("Record the client authoriser and authorisation date, or choose Proposed until confirmed.");return;
    }
    setError("");setSaving(true);
    try {await onSave({...draft,name:draft.name.trim(),definition:{
      ...d,otherKind:draft.kind==="Other"?d.otherKind.trim():"",
      otherDriver:d.drivers.includes("Other")?d.otherDriver.trim():"",
      otherEnvironment:d.environments.includes("Other")?d.otherEnvironment.trim():"",
      otherHosting:d.hosting==="Other"?d.otherHosting.trim():"",
      authorizerName:d.authorizerName.trim(),
    }});} finally {setSaving(false);}
  };
  return <form className="define-form" onSubmit={submit}>
    <header className="define-header">
      <div><span className="define-eyebrow">PREPARE / DEFINE</span><h2>{isNew?"New workspace":"Edit workspace"}</h2>
        <p>Identify the scoped system, why it matters and who authorised its investigation.</p></div>
      <button type="button" onClick={onCancel}>Cancel</button>
    </header>
    <section className="define-section">
      <h3>Scoped system</h3>
      <div className="define-grid">
        <label>System / application name *<input required autoFocus value={draft.name}
          placeholder="e.g. SpectroPay" onChange={e=>patch({name:e.target.value})}/></label>
        <label><span>System owner <span className="define-optional">optional</span></span>
          <input list="define-owner-options" value={draft.owner} placeholder="Owner or team"
            onChange={e=>patch({owner:e.target.value})}/>
          <datalist id="define-owner-options">{stakeholders.map(s=><option key={s.id} value={s.name}/>)}</datalist></label>
      </div>
      <Choice label="System type" options={kinds} value={draft.kind}
        onChange={kind=>patch({kind,members:kind==="System of systems"?draft.members:[]})}/>
      {draft.kind==="Other" && otherText("Describe the system type","otherKind")}
      {draft.kind==="System of systems" && <Multi label="Constituent workspaces" options={(m.workspaces||[]).filter(w=>w.id!==draft.id&&w.kind!=="System of systems").map(w=>w.id)}
        values={draft.members} labelFor={id=>m.workspaces?.find(w=>w.id===id)?.name||id} onChange={members=>patch({members})}/>}
      <label><span>Scope and boundaries <span className="define-optional">optional</span></span><input value={draft.boundary}
        placeholder="e.g. Production payment platform, excluding test" onChange={e=>patch({boundary:e.target.value})}/></label>
    </section>
    <section className="define-section">
      <h3>Why investigate this system?</h3>
      <Multi label="Selection drivers *" options={drivers} values={d.drivers}
        onChange={v=>assign("drivers",v.includes("To be confirmed")&&v.length>1
          ? (d.drivers.includes("To be confirmed")?v.filter(x=>x!=="To be confirmed"):["To be confirmed"]) : v)}/>
      {d.drivers.includes("Other")&&otherText("Other selection driver","otherDriver")}
      <div className="define-grid">
        <Choice label="Business criticality (preliminary)" options={ratings} value={d.criticality}
          onChange={v=>assign("criticality",v)} tone/>
        <Choice label="Investigation priority" options={ratings} value={d.priority}
          onChange={v=>assign("priority",v)} tone/>
      </div>
      <p className="define-help">Consultant judgement at this stage, not a calculated PQC risk rating.</p>
      <label><span>Analyst notes / rationale <span className="define-optional">optional</span></span>
        <textarea rows={2} placeholder="Business justification, assumptions or concerns" value={d.analystNotes}
          onChange={e=>assign("analystNotes",e.target.value)}/></label>
    </section>
    <section className="define-section">
      <h3>Client authorisation</h3>
      <Choice label="Recorded status" options={authorizations} value={d.authorization}
        onChange={v=>setDraft(w=>({...w,definition:{...w.definition,authorization:v,
          ...(v===w.definition.authorization?{}:{authorizerId:"",authorizerName:"",authorizationDate:"",authorizationReference:""})}}))}/>
      {d.authorization!=="Not recorded"&&<>
        <div className="define-grid">
          <label>Client decision-maker {d.authorization==="Authorised"?"*":""}
            <select value={d.authorizerId||"other"} onChange={e=>{
              const s=stakeholders.find(x=>x.id===e.target.value);
              setDraft(w=>({...w,definition:{...w.definition,authorizerId:s?.id||"",authorizerName:s?.name||""}}));
            }}>
              <option value="other">Other / not listed</option>
              {stakeholders.map(s=><option key={s.id} value={s.id}>{s.name}{s.field?" · "+s.field:""}</option>)}
            </select>
          </label>
          <label>Decision date {d.authorization==="Authorised"?"*":""}<input type="date" required={d.authorization==="Authorised"}
            value={d.authorizationDate} onChange={e=>assign("authorizationDate",e.target.value)}/></label>
        </div>
        {!d.authorizerId&&<label>Client decision-maker name {d.authorization==="Authorised"?"*":""}<input
          required={d.authorization==="Authorised"} placeholder="Name or accountable client role" value={d.authorizerName}
          onChange={e=>assign("authorizerName",e.target.value)}/></label>}
        <label><span>Authorisation reference <span className="define-optional">optional</span></span><input placeholder="Email, meeting reference or approved scope"
          value={d.authorizationReference} onChange={e=>assign("authorizationReference",e.target.value)}/></label>
      </>}
      <details className="define-details">
        <summary>Link supporting evidence <span>{draft.evidenceIds.length} selected</span></summary>
        <label>Find evidence<input placeholder="Search the Evidence Library" value={sourceQuery} onChange={e=>findSource(e.target.value)}/></label>
        <div className="define-source-list">
          {m.evidence.filter(e=>(isActiveEvidence(e)||draft.evidenceIds.includes(e.id))&&e.name.toLowerCase().includes(sourceQuery.toLowerCase())).map(e=>
            <label key={e.id}><input type="checkbox" checked={draft.evidenceIds.includes(e.id)} onChange={v=>patch({
              evidenceIds:v.target.checked?[...draft.evidenceIds,e.id]:draft.evidenceIds.filter(id=>id!==e.id)
            })}/>{evidenceLabel(e)}</label>)}
          {!m.evidence.some(e=>isActiveEvidence(e)||draft.evidenceIds.includes(e.id))&&<p>No evidence available yet. Add it later from the Evidence Library.</p>}
        </div>
      </details>
      <p className="define-help">This records the client's reported decision. Saving a workspace does not itself authorise it.</p>
    </section>
    <details className="define-details define-extra">
      <summary>Additional context &amp; consultant team <span>Optional</span></summary>
      <div className="define-grid">
        <label>Business service / unit<input value={d.businessService} onChange={e=>assign("businessService",e.target.value)}/></label>
        <label>Nominated by<input value={d.nominatedBy} onChange={e=>assign("nominatedBy",e.target.value)}/></label>
        <label>Regulatory reference<input value={d.regulatoryReference} onChange={e=>assign("regulatoryReference",e.target.value)}/></label>
        <Dropdown label="Hosting model" options={["Unknown","Cloud","On-premises","Hybrid","Third-party","Other"]} value={d.hosting} onChange={v=>assign("hosting",v)}/>
        {d.hosting==="Other"&&otherText("Other hosting model","otherHosting")}
      </div>
      <Multi label="In-scope environments" options={environments} values={d.environments} onChange={v=>assign("environments",v)}/>
      {d.environments.includes("Other")&&otherText("Other environment","otherEnvironment")}
      <div className="define-grid">
        <Dropdown label="Information sensitivity" options={ratings} value={d.sensitivity} onChange={v=>assign("sensitivity",v)}/>
        <Dropdown label="Confidentiality lifetime" options={["Unknown","Short-lived","Long-lived","Mixed"]} value={d.confidentialityLifetime} onChange={v=>assign("confidentialityLifetime",v)}/>
        <Dropdown label="External exposure" options={["Unknown","Internal only","Partner-facing","Internet-facing","Mixed"]} value={d.exposure} onChange={v=>assign("exposure",v)}/>
        <Dropdown label="Cryptographic dependency" options={["Unknown","Low","Medium","High"]} value={d.cryptoDependency} onChange={v=>assign("cryptoDependency",v)}/>
        <Dropdown label="Anticipated migration complexity" options={["Unknown","Low","Medium","High"]} value={d.migrationComplexity} onChange={v=>assign("migrationComplexity",v)}/>
      </div>
      <Multi label="Assigned consultants" options={m.people||[]} values={draft.team} onChange={team=>patch({team})}/>
    </details>
    {error&&<p className="define-error" role="alert">{error}</p>}
    <footer className="define-footer"><button type="button" onClick={onCancel}>Cancel</button>
      <button type="submit" className="primary" disabled={saving||busy}>{saving?"Saving…":isNew?"Create workspace":"Save workspace"}</button></footer>
  </form>;
}

export function WorkspaceSummary({workspace:w,model:m}:{workspace:Workspace,model:Model}){
  if(!w.definition) return <p className="define-help">Workspace justification not yet recorded.</p>;
  const d={...emptyDefinition(),...w.definition};
  return <div className="define-summary">
    <div className="define-summary-badges">
      <span data-tone={d.criticality.toLowerCase()}>Criticality: {d.criticality}</span>
      <span data-tone={d.priority.toLowerCase()}>Priority: {d.priority}</span>
      <span data-auth={d.authorization.toLowerCase()}>{d.authorization==="Authorised"?"Authorisation recorded":d.authorization==="Not recorded"?"Authorisation not recorded":d.authorization}</span>
    </div>
    <p>{d.drivers.map(x=>x==="Other"?d.otherDriver:x).join(" · ")||"Justification not recorded"}</p>
    {d.authorizerName&&<p className="define-help">Client decision-maker: {m.entries?.find(e=>e.id===d.authorizerId)?.name||d.authorizerName}{d.authorizationDate?" · "+d.authorizationDate:""}</p>}
    {d.analystNotes&&<p className="define-notes">{d.analystNotes}</p>}
    {!!w.evidenceIds?.length&&<p className="define-help">{w.evidenceIds.length} linked evidence record{w.evidenceIds.length===1?"":"s"}</p>}
  </div>;
}
