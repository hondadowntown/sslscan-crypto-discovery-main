/* The Sheet owns all scoring. The dashboard consumes evaluated cells, never infers a score from missing data. */
export const SHEET_ID = '1OffZCGgaD0FQvGyJHY7UesDyyLmg9c0Wa_GB0SR25GY';
export const RANGES = ['Dashboard!A1:H100','01_Perspectives!A2:G201','02_Metric_Register!A2:T201','07_Test_Data!A2:H201','08_Scorecard!A2:V201','09_Widget_Mapping!A2:I201','06_Thresholds!A2:G201'];
const number = n => typeof n === 'number' && Number.isFinite(n) ? n : null;
const string = x => x == null ? '' : String(x);
// Accept older snapshots without exposing colour-only status labels.
const priority = s => ({Green:'Low priority',Amber:'Medium priority',Red:'High priority'}[s] || string(s));
const records = (rows, key) => {
  if (!Array.isArray(rows) || !Array.isArray(rows[0]) || !rows[0].includes(key)) throw Error('Missing required header: '+key);
  const keys=rows[0];
  const out=rows.slice(1).filter(r=>r[0]!==''&&r[0]!=null).map(r=>Object.fromEntries(keys.map((k,i)=>[k,r[i]??''])));
  const ids=new Set();
  for(const r of out){ if(ids.has(r[key]))throw Error('Duplicate ID: '+r[key]);ids.add(r[key]); }
  return out;
};
const sourceRows = (snapshot,name) => {
  const range = snapshot.valueRanges?.find(r=>String(r.range).replaceAll("'","").split('!')[0]===name);
  if(!range?.values)throw Error('Missing sheet: '+name);
  return range.values;
};
export function normalizeSnapshot(snapshot){
  if(snapshot?.schema!=='zeno-sheet-snapshot/1')throw Error('Expected a zeno-sheet-snapshot/1 JSON document');
  const d=sourceRows(snapshot,'Dashboard');
  const p=records(sourceRows(snapshot,'01_Perspectives'),'perspective_id');
  const register=records(sourceRows(snapshot,'02_Metric_Register'),'metric_id');
  const input=records(sourceRows(snapshot,'07_Test_Data'),'metric_id');
  const score=records(sourceRows(snapshot,'08_Scorecard'),'metric_id');
  const widgets=records(sourceRows(snapshot,'09_Widget_Mapping'),'widget_id');
  const thresholdRange=snapshot.valueRanges.find(r=>String(r.range).replaceAll("'","").split('!')[0]==='06_Thresholds');
  const thresholds=thresholdRange?records(thresholdRange.values,'score_id'):[];
  const findRow=(id)=>d.find(r=>r[0]===id);
  const composite=findRow('Overall composite');
  if(!composite || !p.length || !score.length)throw Error('Dashboard summary or scorecard is missing');
  const metrics=score.map(s=>{
    const r=register.find(a=>a.metric_id===s.metric_id);
    if(!r || !p.some(a=>a.perspective_id===s.perspective_id))throw Error('Unmapped metric '+s.metric_id);
    const tr=input.find(a=>a.metric_id===s.metric_id);
    return {id:s.metric_id,perspectiveId:s.perspective_id,name:s.metric_name,unit:s.unit,rule:s.rule,
      polarity:s.polarity,weight:number(s.weight),value:number(s.value),numerator:number(s.numerator),
      denominator:number(s.denominator),assessed:number(s.assessed),eligible:number(s.eligible),coverage:number(s.coverage),
      evidenceAge:number(s.evidence_age_days),observedScore:number(s.observed_score_0_100),
      evidenceGate:string(s.evidence_gate),status:priority(s.status),weightedScore:number(s.weighted_score),
      minCoverage:number(s.min_coverage),maxAge:number(s.max_age_days),widgetId:s.widget_id,testNote:string(s.test_note),
      evidenceDate:dateFromSheet(tr?.evidence_date),question:r.executive_question,type:r.metric_type,
      grain:r.aggregation_grain,deduplicationKey:r.deduplication_key,sourceModule:r.source_module,
      mappingStatus:r.mapping_status,numeratorDefinition:r.numerator_definition,denominatorDefinition:r.denominator_definition,
      drillDimensions:r.drill_dimensions,missingPolicy:r.missing_data_policy,version:r.version};
  });
  const perspectives=p.map(r=>{
    const row=findRow(r.perspective_id);
    if(!row)throw Error('Missing evaluated perspective '+r.perspective_id);
    const readyMetrics=number(row[3]),scoredMetrics=number(row[4]);
    if(readyMetrics===null || scoredMetrics===null)throw Error('Incomplete readiness count for '+r.perspective_id);
    return {id:r.perspective_id,name:r.perspective_name,question:r.executive_question,lifecycle:r.lifecycle,
      weight:number(row[5]),status:priority(row[6]),score:number(row[2]),readyMetrics,scoredMetrics,
      decisionFocus:r.decision_focus,approvalStatus:r.approval_status};
  });
  const overall={score:number(composite[2]),readyMetrics:number(composite[3]),scoredMetrics:number(composite[4]),
    weight:number(composite[5]),status:priority(composite[6]),note:string(composite[7])};
  if(overall.readyMetrics===null || overall.scoredMetrics===null)throw Error('Missing overall evidence counts');
  const actualReady=metrics.filter(m=>Number(m.weight)>0&&m.evidenceGate==='Ready').length;
  if(overall.readyMetrics!==actualReady || overall.scoredMetrics!==metrics.filter(m=>Number(m.weight)>0).length)
    throw Error('Sheet summary disagrees with evaluated metric evidence counts. Check the Google Sheet formulas.');
  for(const m of metrics)if(m.evidenceGate!=='Ready'&&m.weightedScore!==null)throw Error('Ineligible weighted score: '+m.id);
  return {schema:'zeno-dashboard/1',source:snapshot.source||'ZENO Executive Intelligence Model',sheetUrl:snapshot.sheetUrl||'',
    asOf:dateFromSheet(d[2]?.[1])||snapshot.reportingDate||null,fetchedAt:snapshot.fetchedAt||null,
    dataset:string(d[2]?.[3])||'Synthetic SpectroPay scenario',synthetic:true,sourceScope:snapshot.scope||{},
    // The original pilot used the system name as an engagement ID. Keep that source
    // metadata for lineage, but expose the client/workspace distinction to the UI.
    scope:{...(snapshot.scope||{}),engagementId:'synthetic-fintech-client',engagementName:'Synthetic fintech client',workspaceId:snapshot.scope?.workspaceId||'spectropay-payment-platform',workspaceName:'SpectroPay',assessmentLevel:'workspace',engagementAggregated:false},
    overall,perspectives,metrics,widgets,thresholds};
}
export function dateFromSheet(x){
  if(typeof x==='number')return new Date(Date.UTC(1899,11,30)+Math.round(x)*86400000).toISOString().slice(0,10);
  if(typeof x==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(x))return x;
  return null;
}
