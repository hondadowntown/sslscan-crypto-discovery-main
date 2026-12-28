/* Independent illustrative scenarios. Never sum these scenarios to obtain the Sheet's consolidated view. */
export const WORKSPACES=[
  {id:'payments',name:'Payment platform',focusAreas:[{id:'architecture',name:'Architecture & business context'},{id:'crypto',name:'Cryptographic discovery'},{id:'migration',name:'Migration & governance'}]},
  {id:'settlement',name:'Settlement & reconciliation',focusAreas:[{id:'architecture',name:'Architecture & business context'},{id:'crypto',name:'Cryptographic discovery'},{id:'migration',name:'Migration & governance'}]}
];
function priority(s,t){if(s===null)return 'Withheld';return s>=(Number(t?.green_min_score)||85)?'Low priority':s>=(Number(t?.amber_min_score)||60)?'Medium priority':'High priority'}
function fixture(base,ws,focus,index){
 const name=ws.name+(focus?' / '+focus.name:'');
 const variant=focus?(focus.id==='crypto'?1:focus.id==='architecture'?2:3):0;
 const metrics=base.metrics.map((m,i)=>{
   // Deliberate deterministic test cases, including a well-covered score and withheld evidence.
   const total=variant===2?20:40,desired=Math.min(95,Math.max(25,(index===1&&variant===2?90:72+index*7-variant*3)+((i%7)-3)*5));
   let assessed=total,eligible=total,age=2+variant,denominator=null,numerator=null;
   if(m.rule==='ratio'){
     denominator=total;
     numerator=Math.round(total*(m.polarity==='lower'?1-desired/100:desired/100));
   }else if(m.rule==='count')numerator=3+(i%6)+variant;
   else if(m.rule==='sum')numerator=480000+variant*60000+index*120000;
   // Variable data quality illustrates the gate. Architecture scenario is intentionally fully scorable.
   if((variant===1&&['BIM-002','AGI-001'].includes(m.id))||(variant===3&&m.id==='REG-001'))assessed=Math.round(total*.45);
   if(variant===3&&m.id==='MIG-002')numerator=0;
   if(variant===1&&m.id==='REG-001')numerator=null;
   const value=numerator===null?null:m.rule==='ratio'?numerator/denominator:numerator;
   const coverage=assessed/eligible;
   const observed=value===null||m.rule!=='ratio'||m.polarity==='neutral'?null:100*(m.polarity==='lower'?1-value:value);
   const gate=value===null?'Missing input':coverage<(m.minCoverage??.8)?'Insufficient coverage':age>(m.maxAge??30)?'Stale evidence':Number(m.weight)>0&&observed===null?'Not scorable':'Ready';
   const status=gate!=='Ready'?gate:Number(m.weight)===0?'Informational':priority(observed,base.thresholds.find(t=>t.score_id===m.id));
   return {...m,value,numerator,denominator,assessed,eligible,coverage,evidenceAge:age,evidenceGate:gate,observedScore:observed,status,weightedScore:gate==='Ready'&&m.weight>0&&observed!==null?observed*m.weight:null,evidenceDate:base.asOf?new Date(new Date(base.asOf+'T00:00:00Z').getTime()-age*86400000).toISOString().slice(0,10):null,testNote:'Independent synthetic fixture for '+name+'. Illustrative only; not derived from actual scoped records and not additive to the consolidated Google Sheets snapshot.',mappingStatus:'Pilot synthetic fixture; logical source only'};
 });
 const perspectives=base.perspectives.map(p=>{
   const scored=metrics.filter(m=>m.perspectiveId===p.id&&m.weight>0),ready=scored.filter(m=>m.weightedScore!==null);
   const sum=scored.reduce((n,m)=>n+m.weight,0);
   const score=scored.length&&ready.length===scored.length&&Math.abs(sum-1)<1e-8?ready.reduce((n,m)=>n+m.weightedScore,0):null;
   return {...p,score,readyMetrics:ready.length,scoredMetrics:scored.length,status:priority(score,base.thresholds.find(t=>t.score_id===p.id))};
 });
 const overallScore=perspectives.every(p=>p.score!==null)&&Math.abs(perspectives.reduce((n,p)=>n+p.weight,0)-1)<1e-8?perspectives.reduce((n,p)=>n+p.score*p.weight,0):null;
 const overall={score:overallScore,readyMetrics:perspectives.reduce((n,p)=>n+p.readyMetrics,0),scoredMetrics:perspectives.reduce((n,p)=>n+p.scoredMetrics,0),weight:1,status:priority(overallScore,base.thresholds.find(t=>t.score_id==='OVERALL')),note:overallScore===null?'All required perspectives must be scorable.':'Illustrative scoped score; independent of the Sheet aggregate.'};
 return {...base,source:'Synthetic scope demonstration',dataset:'Independent synthetic fixture · '+name,sourceScope:null,scope:{engagementId:base.scope.engagementId,engagementName:base.scope.engagementName,workspaceId:ws.id,workspaceName:ws.name,focusAreaId:focus?.id||null,assessmentLevel:focus?'focus-area':'workspace',engagementAggregated:false},syntheticFixture:true,overall,perspectives,metrics};
}
export function buildDemoScopes(base){
 const models={};WORKSPACES.forEach((ws,i)=>{models[ws.id+':all']=fixture(base,ws,null,i);ws.focusAreas.forEach(f=>{models[ws.id+':'+f.id]=fixture(base,ws,f,i)})});
 return {workspaces:WORKSPACES,models};
}
