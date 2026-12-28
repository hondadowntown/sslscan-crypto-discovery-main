const $ = s => document.querySelector(s);
const e = x => String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons={
 dashboard:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
 scan:'<path d="M3 8V3h5M16 3h5v5M21 16v5h-5M8 21H3v-5M3 12h18"/>',
 shield:'<path d="M12 3 3 7v5c0 5 5 8 9 10 4-2 9-5 9-10V7l-9-4Z"/><path d="M12 8v5m0 3h.01"/>',
 network:'<rect x="8" y="2" width="8" height="6" rx="1"/><rect x="2" y="16" width="7" height="6" rx="1"/><rect x="15" y="16" width="7" height="6" rx="1"/><path d="M12 8v4M5 16v-4h14v4"/>',
 impact:'<path d="M3 12h5l3-8 3 16 3-8h4"/><circle cx="12" cy="12" r="10"/>',
 governance:'<path d="m3 9 9-6 9 6H3Zm2 11h14M7 10v7m5-7v7m5-7v7M3 21h18"/>',
 clipboard:'<rect x="5" y="4" width="14" height="18" rx="2"/><path d="M9 2h6v5H9zM8 13l3 3 5-6"/>',
 layers:'<path d="m12 3 10 5-10 5L2 8l10-5ZM2 13l10 5 10-5M2 18l10 5 10-5"/>',
 route:'<circle cx="5" cy="5" r="2"/><circle cx="19" cy="19" r="2"/><path d="M7 5h8a4 4 0 0 1 0 8H9a3 3 0 0 0 0 6h8"/>',
 menu:'<path d="M4 5h16M4 12h16M4 19h16"/>',
 sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l2 2m10 10 2 2m0-14-2 2M7 17l-2 2"/>',
 moon:'<path d="M21 13a9 9 0 1 1-10-10 7 7 0 0 0 10 10Z"/>',
 refresh:'<path d="M20 7v5h-5M4 17v-5h5"/><path d="M4 12a8 8 0 0 1 14-5l2 5M20 12a8 8 0 0 1-14 5l-2-5"/>',
 export:'<path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/>',
 sliders:'<path d="M4 6h16M4 12h16M4 18h16"/><circle cx="8" cy="6" r="2" fill="currentColor"/><circle cx="15" cy="12" r="2" fill="currentColor"/><circle cx="10" cy="18" r="2" fill="currentColor"/>',
 left:'<path d="m15 5-7 7 7 7"/>',right:'<path d="m9 5 7 7-7 7"/>',up:'<path d="m5 15 7-7 7 7"/>',down:'<path d="m5 9 7 7 7-7"/>',close:'<path d="m5 5 14 14M19 5 5 19"/>',eye:'<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
 print:'<path d="M6 8V3h12v5M6 17H3V9h18v8h-3M6 14h12v7H6z"/>',
 info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
 database:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v7c0 4 16 4 16 0V5M4 12v7c0 4 16 4 16 0v-7"/>',
 check:'<path d="m4 12 5 5L20 6"/>',
 grip:'<path d="M9 5h.01m6 0h.01M9 12h.01m6 0h.01M9 19h.01m6 0h.01" stroke-width="4"/>'
};
const icon=n=>'<svg class="icon" aria-hidden="true" viewBox="0 0 24 24">'+(icons[n]||icons.info)+'</svg>';
const navMap={VIS:['scan','Cryptographic Visibility'],EXP:['shield','Cryptographic Exposure'],PRO:['network','Protocol & PQC Readiness'],BIM:['impact','Business Impact & HNDL'],GOV:['governance','Governance & Exceptions'],REG:['clipboard','Regulatory Assurance'],AGI:['layers','Crypto Agility & Maturity'],MIG:['route','Migration & Investment']};
const read=(key,fallback)=>{try{return JSON.parse(localStorage.getItem('zeno.exec.'+key))??fallback}catch{return fallback}};
const write=(key,value)=>{try{localStorage.setItem('zeno.exec.'+key,JSON.stringify(value))}catch{}};
let data=null, model=null, loading=false, editing=false, exporting=false, search='', statusFilter='all', sortKey='id',sortDir=1, dragId=null;
let theme=read('theme','dark'), collapsed=read('collapsed',true), profile=read('profile','ciso'), layouts=read('layouts',{}), page='overview';
let workspace='all', focus='all', showAllAttention=false, animateGauges=true;
// Adopt the simplified overview once, retaining prior configurations for recovery.
if(read('overviewLayoutVersion',0)!==5){
 const archived=read('previousOverviewLayouts',{});
 for(const k of Object.keys(layouts))if(k.endsWith(':overview')){archived[k]=layouts[k];delete layouts[k]}
 if(Object.keys(archived).length)write('previousOverviewLayouts',archived);
 write('layouts',layouts);write('overviewLayoutVersion',5);
}

const isScopedEmpty=()=>workspace!=='all'&&!data?.scopeFixtures?.models[workspace+':'+focus];
const chooseScope=()=>{animateGauges=true;model=workspace==='all'?data.model:(data.scopeFixtures?.models[workspace+':'+focus]||data.model)};
const currentP=()=>model.perspectives.find(p=>p.id===page);
const currentMetrics=()=>isScopedEmpty()?[]:model.metrics.filter(m=>page==='overview'||m.perspectiveId===page);
const headline=['VIS-001','PRO-001','BIM-001','MIG-002'];
const labelMap={'VIS-001':'Host scan coverage','PRO-001':'PQC key establishment','BIM-001':'Critical services exposed','MIG-002':'Validated risk closure'};
const shortGate=s=>s==='Insufficient coverage'?'Low coverage':s==='Missing input'?'Missing input':s==='Stale evidence'?'Stale evidence':s==='Withheld'?'Withheld':s;
const tone=s=>s==='Low priority'?'green':s==='Medium priority'?'amber':s==='High priority'?'red':s==='Informational'?'info':'neutral';
const pill=(s,short=false)=>'<span class="status-pill '+tone(s)+'" title="'+e(['High priority','Medium priority','Low priority'].includes(s)?s+' for remediation, based on readiness score; not risk severity':s)+'">'+e(short?shortGate(s):s)+'</span>';
// Presentation only: preserve full precision for ranking, gates, calculations and exports.
const integer=v=>v==null||!Number.isFinite(v)?'n.a.':String(Math.round(v));
const pctNumber=v=>v==null?'n.a.':integer(100*v);
const pct=v=>v==null?'n.a.':pctNumber(v)+'%';
const score=integer;
// Keep the count-up timing aligned with the visual motion. Only actual scored
// readings animate; the rendered markup always contains the final value as fallback.
const SEGMENT_DELAY_MS=28, SEGMENT_FADE_MS=1400, NEEDLE_SWEEP_MS=3400;
let countFrame=null;
function countAttrs(raw,mode='segments'){
 if(!animateGauges||raw==null||!Number.isFinite(raw))return '';
 const target=Math.round(raw);
 if(target===0)return '';
 const duration=mode==='needle'?NEEDLE_SWEEP_MS:SEGMENT_FADE_MS+Math.max(0,Math.round(clamp100(raw))-1)*SEGMENT_DELAY_MS;
 return ' data-count-to="'+target+'" data-count-duration="'+duration+'" data-count-mode="'+mode+'"';
}
function needleProgress(t){
 // Match cubic-bezier(.16,.8,.3,1), as used by instrument-sweep.
 if(t<=0)return 0;if(t>=1)return 1;
 const cubic=(u,a,b)=>3*(1-u)*(1-u)*u*a+3*(1-u)*u*u*b+u*u*u;
 let lo=0,hi=1;
 for(let i=0;i<16;i++){const u=(lo+hi)/2;if(cubic(u,.16,.3)<t)lo=u;else hi=u;}
 return cubic((lo+hi)/2,.8,1);
}
function countReading(target,elapsed,duration,mode){
 const p=Math.max(0,Math.min(1,elapsed/duration)),f=mode==='needle'?needleProgress(p):p;
 return p===1?target:Math.sign(target)*Math.floor(Math.abs(target)*f);
}
function stopCountUps(){
 if(countFrame!==null&&typeof window.cancelAnimationFrame==='function')window.cancelAnimationFrame(countFrame);
 countFrame=null;
}
function startCountUps(){
 if(!animateGauges||typeof window.requestAnimationFrame!=='function'||window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches)return;
 const entries=Array.from(document.querySelectorAll('[data-count-to]'),el=>({el,target:Number(el.dataset.countTo),duration:Number(el.dataset.countDuration),mode:el.dataset.countMode})).filter(x=>Number.isFinite(x.target)&&x.duration>0);
 if(!entries.length)return;
 for(const x of entries)x.el.textContent='0';
 let started=null;
 const frame=now=>{
  if(started===null)started=now;
  const elapsed=now-started;
  let active=false;
  for(const x of entries){
   const value=String(countReading(x.target,elapsed,x.duration,x.mode));
   if(x.el.textContent!==value)x.el.textContent=value;
   if(elapsed<x.duration)active=true;
  }
  countFrame=active?window.requestAnimationFrame(frame):null;
 };
 countFrame=window.requestAnimationFrame(frame);
}

const val=(m,withPercent=true)=>!m||m.value==null?'n.a.':m.unit==='percent'?(withPercent?pct(m.value):pctNumber(m.value)):m.unit==='SAR'?'SAR '+Math.round(m.value).toLocaleString('en-US'):Math.round(m.value).toLocaleString('en-US');
const dateLabel=x=>x?new Date(x+'T12:00:00').toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric'}):'Not specified';
const syncTime=x=>x?new Date(x).toLocaleString('en-GB',{dateStyle:'short',timeStyle:'short'}):'Not available';
const getMetric=id=>model.metrics.find(m=>m.id===id);
function textBtn(label,ic,action,css='',attrs=''){return '<button type="button" class="button '+css+'" data-action="'+action+'" '+attrs+'>'+icon(ic)+'<span class="label">'+e(label)+'</span></button>'}
function iconBtn(label,ic,action,attrs=''){return '<button type="button" class="icon-btn" aria-label="'+e(label)+'" title="'+e(label)+'" data-action="'+action+'" '+attrs+'>'+icon(ic)+'</button>'}
const metricTitle=(m,title=m?.name||'')=>['KPI','KRI'].includes(m?.type)?title+' ('+m.type+')':title;
function metricButton(m,title=m.name,showType=true){return '<button class="metric-link" data-action="metric" data-id="'+e(m.id)+'" title="Inspect metric '+e(m.id)+'">'+e(showType?metricTitle(m,title):title)+'</button>'}
function toast(msg){const t=$('#toast');t.textContent=msg;t.classList.add('visible');clearTimeout(toast.timer);toast.timer=setTimeout(()=>t.classList.remove('visible'),4200)}
function baseLayout(){
 if(page==='overview'){
  const core=[['hero',5,false],['perspectives',7,false],['attention',12,false],['business',4,false],['migration-summary',4,false],['regulatory-summary',4,false]];
  const optional=[...headline.filter(id=>getMetric(id)).map(id=>['metric:'+id,3,true]),['trend',7,true],['evidence',5,true],['table',12,true]];
  return [...core,...optional];
 }
 const base=[['hero',12],...currentMetrics().map(m=>['metric:'+m.id,4]),['metric-scores',7],['evidence',5],['attention',12],['table',12]];
 return base.map(([id,span])=>[id,span,profile==='board'&&(id==='table'||id==='evidence')]);
}
function key(){return profile+':'+page}
function getLayout(){
 const base=baseLayout();const old=layouts[key()]||[];
 const hadRadar=old.some(x=>x[0]==='radar');
 const existing=old.filter(x=>base.some(b=>b[0]===x[0])).map(([id,span,hidden])=>[id,hadRadar&&id==='perspectives'?12:[3,4,5,6,7,8,9,12].includes(span)?span:6,!!hidden]);
 for(const w of base)if(!existing.some(x=>x[0]===w[0]))existing.push(w);
 // One-time migration: remove the obsolete radar and expand the scorecard.
 if(hadRadar){layouts[key()]=existing;write('layouts',layouts)}
 return existing;
}
function setLayout(l){layouts[key()]=l;write('layouts',layouts);render()}
function widgetName(id){if(id.startsWith('metric:'))return metricTitle(getMetric(id.slice(7)),getMetric(id.slice(7))?.name||id);return {hero:'Executive readiness',perspectives:'Executive balanced scorecard',business:'Business exposure','migration-summary':'Migration performance','regulatory-summary':'Regulatory assurance',trend:'Illustrative progress trend',evidence:'Evidence readiness',attention:'Executive attention',table:'Metric register', 'metric-scores':'Metric performance'}[id]||id}
function widgetTools(id,span){
 if(!editing)return '';
 const opts=[3,4,5,6,7,8,9,12].map(n=>'<option value="'+n+'"'+(n===span?' selected':'')+'>'+n+'/12</option>').join('');
 return '<div class="widget-tools">'+icon('grip')+iconBtn('Move earlier','up','move','data-id="'+e(id)+'" data-dir="-1"')+iconBtn('Move later','down','move','data-id="'+e(id)+'" data-dir="1"')+'<select aria-label="Widget width" data-width="'+e(id)+'">'+opts+'</select>'+iconBtn('Hide widget','close','hide','data-id="'+e(id)+'"')+'</div>';
}
function widget(id,span,body,title=null,sub='',cls=''){
 return '<article class="widget '+cls+'" style="--span:'+span+'" data-widget="'+e(id)+'"><header class="widget-head" '+(editing?'draggable="true" data-drag="'+e(id)+'"':'')+'><div><h3 class="widget-title">'+(title??e(widgetName(id)))+'</h3>'+(sub?'<div class="widget-sub">'+e(sub)+'</div>':'')+'</div>'+widgetTools(id,span)+'</header><div class="widget-body">'+body+'</div></article>';
}
// All visual boundaries are taken from the current score model, not hard-coded display bands.
const clamp100=v=>Math.max(0,Math.min(100,v));
function limits(id){
 const t=model.thresholds.find(t=>t.score_id===id);
 if(!t||t.amber_min_score===''||t.green_min_score===''||t.amber_min_score==null||t.green_min_score==null)return null;
 const a=Number(t.amber_min_score),g=Number(t.green_min_score);
 return Number.isFinite(a)&&Number.isFinite(g)&&a>=0&&g>a&&g<=100?{a,g}:null;
}
const readiness=(s,t)=>s==null?'Score withheld':!t?'Thresholds unavailable':s<t.a?'Low readiness':s<t.g?'Medium readiness':'High readiness';
const zone=(s,t)=>!t?'var(--dim)':s<t.a?'var(--gauge-red)':s<t.g?'var(--gauge-amber)':'var(--gauge-green)';
function heat(s,t){
 if(!t||s==null)return 'var(--dim)';
 // Blend within each band while preserving an obvious threshold transition.
 const mix=(a,b,k)=>'color-mix(in srgb, '+a+' '+Math.round(100*(1-k))+'%, '+b+')';
 if(s<t.a)return mix('var(--gauge-red)','var(--gauge-amber)',.6*s/Math.max(1,t.a));
 if(s<t.g)return mix('var(--gauge-amber)','var(--gauge-green)',.55*(s-t.a)/Math.max(1,t.g-t.a));
 return mix('var(--gauge-green)','var(--gauge-amber)',.14*(100-s)/Math.max(1,100-t.g));
}
const norm=(v,polarity)=>polarity==='lower'?100-v:v;
const thresholdText=(t,polarity='higher')=>!t?'No valid thresholds are available.':polarity==='lower'?'Lower is better. Low priority at or below '+(100-t.g)+'%; medium priority above '+(100-t.g)+'% through '+(100-t.a)+'%; high priority above '+(100-t.a)+'%.':'Higher is better. High priority below '+t.a+'%; medium priority from '+t.a+'% to below '+t.g+'%; low priority from '+t.g+'%.';
function info(title,detail){return '<button type="button" class="gauge-info" title="'+e(detail)+'" aria-label="'+e('More information: '+title)+'" data-action="help" data-title="'+e(title)+'" data-info="'+e(detail)+'">'+icon('info')+'</button>'}
function metricHelp(m){return m.question+' '+(model.perspectives.find(p=>p.id===m.perspectiveId)?.decisionFocus||'')+'. '+thresholdText(limits(m.id),m.polarity)+' Evidence gate: '+m.evidenceGate+'. Source: '+m.sourceModule+'. Select the metric to inspect its calculation and evidence.'}
function scopeHeading(){
 const sc=model.scope,eng=sc.engagementName||'Engagement',ws=sc.workspaceName||'Workspace';
 if(sc.engagementAggregated||sc.assessmentLevel==='engagement')return {name:eng,detail:'Engagement-wide score across assessed workspaces for '+eng+'.'};
 if(sc.assessmentLevel==='focus-area'){const f=data.scopeFixtures?.workspaces.find(w=>w.id===sc.workspaceId)?.focusAreas.find(f=>f.id===sc.focusAreaId);return {name:ws+' / '+(sc.focusAreaName||f?.name||sc.focusAreaId||'Focus Area'),detail:'Focus Area within '+ws+' in '+eng+'. This pilot fixture is independent and must not be added to other workspace scores.'}}
 return {name:ws,detail:'Workspace-level readiness for '+ws+' within '+eng+'. '+(model.syntheticFixture?'Independent synthetic scenario; not additive.':'This is a single assessed workspace, not a multi-workspace engagement aggregate.')};
}
const coord=(cx,cy,r,a)=>[cx+r*Math.cos(a),cy+r*Math.sin(a)].map(v=>v.toFixed(3));
function tick(cx,cy,r1,r2,a,colour,lit,i,cls){const [x1,y1]=coord(cx,cy,r1,a),[x2,y2]=coord(cx,cy,r2,a);return '<line class="'+cls+' '+(lit?'gauge-lit':'gauge-dim')+'" x1="'+x1+'" y1="'+y1+'" x2="'+x2+'" y2="'+y2+'" stroke="'+colour+'" style="--tick-delay:'+i*SEGMENT_DELAY_MS+'ms"/>'}
function fullGauge(s,t){
 const known=s!=null&&Number.isFinite(s),n=known?clamp100(s):0;
 const ticks=Array.from({length:100},(_,i)=>tick(150,150,127,142,-Math.PI/2+(i+.5)*Math.PI*2/100,heat(i+.5,t),known&&i<Math.round(n),i,'full-tick')).join('');
 const centre=known?heat(n,t):'var(--dim)', label=readiness(s,t);
 return '<svg class="full-gauge '+(animateGauges?'gauge-motion':'')+'" viewBox="0 0 300 300" role="img" aria-label="'+e(known?Math.round(n)+'%, '+label:label)+'"><defs><radialGradient id="readiness-heat" cx="32%" cy="19%" r="95%"><stop offset="0%" stop-color="'+centre+'"/><stop offset="100%" stop-color="color-mix(in srgb,'+centre+' 48%,#102032)"/></radialGradient></defs><circle cx="150" cy="150" r="118" fill="none" stroke="var(--line)" stroke-width="1.5"/><circle cx="150" cy="150" r="111" fill="url(#readiness-heat)" stroke="'+centre+'" stroke-width="1.2"/>'+ticks+'<text class="dial-number" x="150" y="155" text-anchor="middle"'+countAttrs(known?n:null)+'>'+(known?integer(n):'n.a.')+'</text><text class="dial-readiness" x="150" y="182" text-anchor="middle">'+e(label)+'</text></svg>';
}
function arcPath(cx,cy,r,from,to){const a=coord(cx,cy,r,Math.PI+from*Math.PI/100),b=coord(cx,cy,r,Math.PI+to*Math.PI/100);return 'M'+a.join(' ')+' A'+r+' '+r+' 0 0 1 '+b.join(' ')}
function gaugeBands(t,polarity){
 if(!t)return [[0,100,'var(--dim)']];
 return polarity==='lower'?[[0,100-t.g,'var(--gauge-green)'],[100-t.g,100-t.a,'var(--gauge-amber)'],[100-t.a,100,'var(--gauge-red)']]:[[0,t.a,'var(--gauge-red)'],[t.a,t.g,'var(--gauge-amber)'],[t.g,100,'var(--gauge-green)']];
}
function halfGauge(m){
 const t=limits(m.id),known=m.evidenceGate==='Ready'&&m.unit==='percent'&&m.value!=null&&Number.isFinite(m.value),n=known?clamp100(m.value*100):0;
 const bands=gaugeBands(t,m.polarity).filter(([a,b])=>b>a).map(([a,b,c])=>'<path class="gauge-band" d="'+arcPath(110,112,97,a,b)+'" stroke="'+c+'"/>').join('');
 const ticks=Array.from({length:100},(_,i)=>tick(110,112,i%10===0?76:80,89,Math.PI+(i+.5)*Math.PI/100,heat(norm(i+.5,m.polarity),t),known&&i<Math.round(n),i,'half-tick')).join('');
 return '<svg class="half-gauge '+(animateGauges?'gauge-motion':'')+'" viewBox="0 0 220 137" role="img" aria-label="'+e(known?metricTitle(m)+': '+val(m)+', '+m.status+'; '+(m.polarity==='lower'?'lower is better':'higher is better'):'Score withheld: '+m.evidenceGate)+'" data-gauge-id="'+e(m.id)+'" data-gauge-value="'+(known?n:'withheld')+'">'+bands+ticks+'<text x="110" y="83" class="half-number '+(known?tone(m.status):'neutral')+'" text-anchor="middle"'+countAttrs(known?n:null,'needle')+'>'+e(known?integer(n):'Withheld')+'</text>'+(known?'<g class="gauge-needle" style="--needle-angle:'+n*1.8+'deg"><path d="M114 110 L25 112 L114 114 Z"/><circle cx="110" cy="112" r="4.5"/></g>':'')+'<text x="12" y="132" class="gauge-end">0</text><text x="208" y="132" text-anchor="end" class="gauge-end">100</text></svg>';
}
function segmentedMeter(n,status){
 const known=n!=null&&Number.isFinite(n),lit=known?Math.round(clamp100(n)):0;
 // Fixed 100 cells, each representing one percentage point. Equal-width cells and gaps
 // are independent of the value; only complete cells illuminate.
 const segments=Array.from({length:100},(_,i)=>'<span class="meter-cell'+(i<lit?' meter-lit':'')+'"'+(i<lit?' style="--mix:'+Math.round(100*(1-i/Math.max(1,lit-1)))+'%;--tick-delay:'+i*SEGMENT_DELAY_MS+'ms"':'')+' aria-hidden="true"></span>').join('');
 return '<div class="segmented-meter '+tone(status)+' '+(known?'':'withheld-meter')+(known&&animateGauges?' meter-motion':'')+'" role="img" aria-label="'+e(known?integer(n)+' percent':'Score withheld')+'" data-segments="100" data-lit="'+lit+'">'+segments+'</div>';
}
function hero(span){
 if(page==='overview'){
  const o=model.overall,ready=model.perspectives.filter(p=>p.score!==null).length,sc=scopeHeading(),t=limits('OVERALL');
  const body='<div class="readiness-focus">'+fullGauge(o.score,t)+'</div><div class="readiness-evidence"><div><span>Scoring eligibility</span><strong>'+o.readyMetrics+' / '+o.scoredMetrics+'</strong></div><div><span>Perspectives scorable</span><strong>'+ready+' / '+model.perspectives.length+'</strong></div></div>';
  return widget('hero',span,body,e(sc.name)+' Quantum Readiness (%) '+info(sc.name+' Quantum Readiness',sc.detail+' Weighted composite of KPI and KRI scores across eight perspectives. '+thresholdText(t)+' '+o.note),'','hero executive-hero');
 }
 const p=currentP(),o=p||model.overall, n=o.readyMetrics, total=o.scoredMetrics, ready=model.perspectives.filter(x=>x.score!==null).length;
 const body='<div class="hero-row"><div class="hero-main"><div class="big '+(o.score===null?'withheld':'')+'">'+(o.score===null?'Score withheld':score(o.score))+'</div><p>'+e(o.score===null?(p?'Required scored metrics have not all passed their evidence gates.':model.overall.note):(p?p.question:'Weighted executive readiness score'))+'</p></div><div class="hero-stat"><label>Scored metrics ready</label><div class="value">'+n+'<small> / '+total+'</small></div><div class="progress"><i style="width:'+(total?100*n/total:0)+'%"></i></div></div><div class="hero-stat"><label>'+(p?'Perspective weight':'Perspectives scorable')+'</label><div class="value">'+(p?pct(p.weight):ready+'<small> / '+model.perspectives.length+'</small>')+'</div><span class="tiny">'+(p?e(p.lifecycle):e((model.perspectives.length-ready)+' withheld'))+'</span></div><div class="hero-stat"><label>Remediation priority</label>'+pill(o.status)+'<span class="tiny">'+(p?e(p.approvalStatus):'Draft scoring model')+'</span></div></div>';
 return widget('hero',span,body,p?e(p.name)+' readiness (%)':'Overall quantum readiness (%)','','hero');
}
function kpi(id,span){
 const m=getMetric(id.slice(7));if(!m)return '';
 const color=m.status==='Low priority'?'var(--green)':m.status==='Medium priority'?'var(--amber)':m.status==='High priority'?'var(--red)':'var(--violet)';
 const display=m.unit==='percent'&&m.value!==null?m.value*100:0;
 const ring=m.unit==='percent'?'<div class="ring '+(m.evidenceGate!=='Ready'?'is-withheld':'')+'" style="--pct:'+Math.min(100,Math.max(0,display))+';--ring-color:'+color+'" title="Raw metric value, not a confirmed readiness score"><span>'+(m.evidenceGate==='Ready'?'Raw':'Gate')+'</span></div>':'';
 const body='<div class="kpi-row"><button class="bare-btn kpi-value" data-action="metric" data-id="'+e(m.id)+'">'+e(val(m,false))+'</button>'+ring+'</div><div class="kpi-foot"><span title="Assessed / eligible evidence">Evidence '+pct(m.coverage)+'</span>'+pill(m.status,true)+'</div>';
 return widget(id,span,body,metricButton(m,page==='overview'?(labelMap[m.id]||m.name):m.name)+(m.unit==='percent'?' (%)':''),'','kpi');
}
function perspectives(span){
 const tiles=model.perspectives.map(p=>'<button class="scorecard-tile '+tone(p.status)+'-tile" data-action="navigate" data-id="'+e(p.id)+'" title="Open '+e(p.name)+'" aria-label="'+e(p.name+', '+(p.score===null?'score withheld':score(p.score)+' percent')+', '+p.status)+'"><span class="scorecard-name">'+e(p.name)+'</span>'+segmentedMeter(p.score,p.status)+'<div class="scorecard-measure"><strong'+countAttrs(p.score)+'>'+score(p.score)+'</strong><span class="scorecard-status">'+e(p.status)+'</span></div></button>');
 return widget('perspectives',span,'<div class="scorecard-tiles">'+tiles.join('')+'</div>','Executive balanced scorecard (%)','Composite KPI/KRI scores · select a perspective to explore','scorecard');
}
function executiveSummary(span,id){
 const map={business:['Business exposure','BIM-001'],'migration-summary':['Migration performance','MIG-001'],'regulatory-summary':['Regulatory assurance','REG-001']};
 const [name,mid]=map[id],m=getMetric(mid);
 if(!m)return widget(id,span,'<p class="widget-sub">Metric unavailable.</p>',e(name)+' (%)');
 const known=m.evidenceGate==='Ready'&&m.value!=null&&Number.isFinite(m.value);
 const body='<div class="outcome-label">'+metricButton(m,m.name,false)+'</div><button type="button" class="outcome-number '+(known?tone(m.status):'neutral')+'" data-action="metric" data-id="'+e(m.id)+'" aria-label="'+e(known?val(m)+'; inspect '+m.name:'Score withheld; inspect '+m.name)+'"'+countAttrs(known?m.value*100:null)+'>'+e(known?pctNumber(m.value):'Withheld')+'</button>'+segmentedMeter(known?m.value*100:null,m.status)+'<div class="outcome-meta">'+pill(m.status,true)+'</div>';
 return widget(id,span,body,e(metricTitle(m,name))+' (%) '+info(metricTitle(m,name),metricHelp(m)),'','executive-summary');
}
function illustrativeHistory(){
 const asOf=model.asOf||'2026-12-25';
 const periods=[90,60,30,0].map(days=>{const date=new Date(Date.parse(asOf+'T00:00:00Z')-86400000*days);return date.toISOString().slice(0,10)});
 const series=['VIS-001','PRO-001'].map((id,j)=>{const m=getMetric(id);if(!m||m.unit!=='percent'||m.value===null)return null;const ratios=j?[.15,.40,.72,1]:[.58,.71,.86,1];return {id,name:metricTitle(m,labelMap[id]),values:ratios.map(r=>Math.round(m.value*r*1000)/10),colour:j?'pink':'cyan'};}).filter(Boolean);
 return {label:'Illustrative synthetic history; latest point uses current scoped value, previous points are generated examples, not recorded assessment history.',periods,series};
}
function trend(span){
 return widget('trend',span,'<canvas class="chart-canvas" id="trend-canvas" role="img" aria-label="Illustrative synthetic progress line chart, not historical evidence"></canvas><div class="chart-legend"><span><i class="legend-swatch" style="background:var(--cyan)"></i>'+e(metricTitle(getMetric('VIS-001'),'Host scan coverage'))+'</span><span><i class="legend-swatch" style="background:var(--pink)"></i>'+e(metricTitle(getMetric('PRO-001'),'PQC key establishment'))+'</span></div><div class="widget-sub" style="margin-top:5px">Earlier points are synthetic examples; the last point is the current scope value.</div>','Illustrative progress trend (%)','90-day demonstration · not measured history');
}
function drawTrend(){
 const c=$('#trend-canvas');if(!c)return;
 const r=c.getBoundingClientRect(),d=window.devicePixelRatio||1;c.width=Math.round(r.width*d);c.height=Math.round(r.height*d);const ctx=c.getContext('2d');ctx.scale(d,d);
 const st=getComputedStyle(document.documentElement),col=k=>st.getPropertyValue(k).trim(),h=r.height,w=r.width;
 const history=illustrativeHistory(),left=37,right=16,top=14,bottom=28,plotW=w-left-right,plotH=h-top-bottom;
 const x=i=>left+i*plotW/3,y=v=>top+(100-v)/100*plotH;
 ctx.font='10px -apple-system, Segoe UI, sans-serif';ctx.textBaseline='middle';ctx.textAlign='right';
 for(const v of [0,25,50,75,100]){ctx.beginPath();ctx.moveTo(left,y(v));ctx.lineTo(w-right,y(v));ctx.strokeStyle=col('--line');ctx.stroke();ctx.fillStyle=col('--dim');ctx.fillText(v,left-6,y(v))}
 ctx.textAlign='center';history.periods.forEach((date,i)=>{ctx.fillStyle=col('--dim');ctx.fillText(new Date(date+'T00:00:00Z').toLocaleDateString('en-GB',{day:'numeric',month:'short',timeZone:'UTC'}),x(i),h-11)});
 history.series.forEach((s,i)=>{const color=col(s.colour==='cyan'?'--cyan':'--pink');ctx.beginPath();s.values.forEach((v,k)=>k?ctx.lineTo(x(k),y(v)):ctx.moveTo(x(k),y(v)));ctx.lineTo(x(3),y(0));ctx.lineTo(x(0),y(0));ctx.closePath();const fade=ctx.createLinearGradient(0,top,0,h-bottom);fade.addColorStop(0,color+'36');fade.addColorStop(1,color+'05');ctx.fillStyle=fade;ctx.fill();ctx.beginPath();s.values.forEach((v,k)=>k?ctx.lineTo(x(k),y(v)):ctx.moveTo(x(k),y(v)));ctx.strokeStyle=color;ctx.lineWidth=2.5;ctx.stroke();s.values.forEach((v,k)=>{ctx.beginPath();ctx.arc(x(k),y(v),k===3?4.7:3,0,Math.PI*2);ctx.fillStyle=color;ctx.fill();ctx.strokeStyle=col('--panel');ctx.lineWidth=1;ctx.stroke()})});
}
function evidence(span){
 const metrics=currentMetrics(), scored=metrics.filter(m=>m.weight>0), ready=scored.filter(m=>m.evidenceGate==='Ready').length, blocked=scored.length-ready, info=metrics.length-scored.length;
 const rows=(page==='overview'?model.perspectives.map(p=>({label:p.id,n:p.readyMetrics,total:p.scoredMetrics})):metrics.map(m=>({label:m.id,n:m.assessed,total:m.eligible}))).map(p=>'<div class="evidence-row"><span class="table-id" title="'+e(p.label)+'">'+e(page==='overview'?p.label:p.label.slice(-3))+'</span><div class="progress" aria-label="'+e(p.label)+' '+p.n+' of '+p.total+'"><i style="width:'+(p.total&&p.n!==null?Math.min(100,100*p.n/p.total):0)+'%"></i></div><strong>'+(p.n??'—')+'/'+(p.total??'—')+'</strong></div>').join('');
 const segment='<div class="segmented" aria-label="'+ready+' ready, '+blocked+' withheld, '+info+' informational"><i class="seg-ready" style="width:'+(100*ready/Math.max(1,metrics.length))+'%"></i><i class="seg-blocked" style="width:'+(100*blocked/Math.max(1,metrics.length))+'%"></i><i class="seg-info" style="width:'+(100*info/Math.max(1,metrics.length))+'%"></i></div>';
 const body='<div class="evidence-head"><div><div class="count" style="color:var(--cyan)">'+ready+'</div><div class="cap">Ready scored</div></div><div><div class="count" style="color:var(--violet)">'+blocked+'</div><div class="cap">Withheld scored</div></div><div><div class="count" style="color:var(--muted)">'+info+'</div><div class="cap">Informational</div></div></div>'+segment+'<div class="evidence-bars">'+rows+'</div>';
 return widget('evidence',span,body,page==='overview'?'Evidence readiness':'Metric evidence coverage',page==='overview'?'Ready scored metrics per perspective':'Assessed / eligible population');
}
function attentionCandidates(){
 const rank=m=>m.evidenceGate!=='Ready'?0:m.status==='High priority'?1:2;
 return currentMetrics().filter(m=>m.weight>0&&(m.evidenceGate!=='Ready'||m.status==='High priority'||m.status==='Medium priority')).sort((a,b)=>rank(a)-rank(b)||(a.observedScore??Infinity)-(b.observedScore??Infinity)||a.id.localeCompare(b.id));
}
function attention(span){
 if(page==='overview'){
  const candidates=attentionCandidates(),visible=candidates.slice(0,10);
  const rows=visible.map(m=>'<div class="attention-gauge-card"><div class="attention-gauge-title">'+metricButton(m)+' '+info(metricTitle(m),metricHelp(m))+'</div>'+halfGauge(m)+'<div class="attention-gauge-status">'+pill(m.status,true)+'</div><p>'+e(m.evidenceGate!=='Ready'?'Resolve '+m.evidenceGate.toLowerCase()+(m.value==null?'':'. Unverified raw value: '+val(m)):(model.perspectives.find(p=>p.id===m.perspectiveId)?.decisionFocus||m.question))+'</p></div>').join('');
  return widget('attention',span,'<div class="attention-gauge-grid">'+(rows||'<p class="widget-sub">No high- or medium-priority or evidence-blocked scored metrics.</p>')+'</div>','Executive attention (%) '+info('Executive attention','Top ten scored concerns in the selected scope. Evidence gaps first, then high and medium remediation priority, ordered by lowest normalized readiness score within each group. Informational and low-priority metrics are excluded. Dials show raw percentage values: exposure measures have reversed RAG boundaries (lower is better). Withheld values do not illuminate or move a needle.'),'Top '+visible.length+' concerns · ordered by evidence gaps and remediation priority','executive-attention');
 }
 const metrics=currentMetrics().filter(m=>m.weight>0&&(m.evidenceGate!=='Ready'||m.status==='High priority'));
 const list=metrics.sort((a,b)=>(a.evidenceGate==='Ready')-(b.evidenceGate==='Ready')).map(m=>'<div class="attention-row"><div><div class="name">'+metricButton(m)+'</div><div class="reason">'+e(m.id)+' · '+e(m.sourceModule)+'</div></div><div class="description">'+e(model.perspectives.find(p=>p.id===m.perspectiveId)?.decisionFocus||m.question)+'</div>'+pill(m.status,true)+'</div>').join('');
 return widget('attention',span,list||'<p class="widget-sub">No high-priority or evidence-blocked scored metrics in this view.</p>','Executive decisions','Prioritise evidence gaps and high-priority remediation');
}
function metricScores(span){
 const ms=currentMetrics().filter(m=>m.weight>0);
 const rows=ms.map(m=>'<div class="perspective-line"><span class="name">'+metricButton(m)+'</span><div class="bar '+(m.evidenceGate!=='Ready'?'is-withheld':'')+'">'+(m.evidenceGate==='Ready'&&m.observedScore!==null?'<i style="width:'+m.observedScore+'%"></i>':'')+'</div><span class="number">'+(m.evidenceGate==='Ready'?score(m.observedScore):'—')+'</span>'+pill(m.status,true)+'</div>').join('');
 return widget('metric-scores',span,'<div class="perspective-list">'+rows+'</div>','Metric performance (%)','Eligible normalized scores');
}
function table(span){return widget('table',span,'<div class="table-actions"><input aria-label="Search metrics" id="metric-search" placeholder="Search metric, source or ID…" value="'+e(search)+'"><select class="select" id="metric-status" aria-label="Filter priority or evidence gate"><option value="all">All priorities / gates</option>'+['High priority','Medium priority','Low priority','Informational','Withheld / evidence gate'].map(s=>'<option '+(statusFilter===s?'selected':'')+'>'+s+'</option>').join('')+'</select><span class="result-count" id="row-count"></span></div><div class="table-wrap" id="table-rows"></div><div class="widget-sub" style="margin-top:7px">* Observed score only; evidence gate prevents aggregation.</div>','Metric-level intelligence','Select a metric to inspect its lineage, evidence and score');}
function renderTable(){
 const root=$('#table-rows');if(!root)return;
 let rows=currentMetrics().filter(m=>{const q=search.toLowerCase();return [m.name,m.id,m.type,m.sourceModule,m.question].join(' ').toLowerCase().includes(q)&&(statusFilter==='all'||(statusFilter==='Withheld / evidence gate'?m.evidenceGate!=='Ready':m.status===statusFilter))});
 rows.sort((a,b)=>{const x=a[sortKey],y=b[sortKey];return (x==null)-(y==null)||sortDir*(typeof x==='number'&&typeof y==='number'?x-y:String(x??'').localeCompare(String(y??'')))});
 const count=$('#row-count');if(count)count.textContent=rows.length+' of '+currentMetrics().length+' metrics';
 const headers=[['id','Metric ID'],['name','Metric'],['value','Value'],['coverage','Evidence'],['observedScore','Observed score'],['status','Priority / evidence gate'],['weight','Weight'],['sourceModule','Source']];
 root.innerHTML='<table><thead><tr>'+headers.map(([k,t])=>'<th scope="col" data-sort="'+k+'" class="'+(['value','coverage','observedScore','weight'].includes(k)?'numeric':'')+'" tabindex="0">'+e(t)+(sortKey===k?(sortDir===1?' ↑':' ↓'):'')+'</th>').join('')+'</tr></thead><tbody>'+rows.map(m=>'<tr><td class="table-id">'+e(m.id)+'</td><td class="table-name"><strong>'+metricButton(m)+'</strong></td><td class="numeric">'+e(val(m))+'</td><td class="numeric">'+pct(m.coverage)+'</td><td class="numeric">'+score(m.observedScore)+(m.evidenceGate!=='Ready'&&m.observedScore!==null?' *':'')+'</td><td>'+pill(m.status)+'</td><td class="numeric">'+pct(m.weight)+'</td><td>'+e(m.sourceModule)+'</td></tr>').join('')+(rows.length?'':'<tr><td colspan="8">No matching metrics.</td></tr>')+'</tbody></table>';
}
function widgetHtml([id,span,hidden]){
 if(hidden)return '';
 if(id==='hero')return hero(span);
 if(id.startsWith('metric:'))return kpi(id,span);
 if(id==='perspectives')return perspectives(span);
 if(id==='business'||id==='migration-summary'||id==='regulatory-summary')return executiveSummary(span,id);
 if(id==='trend')return trend(span);
 if(id==='evidence')return evidence(span);
 if(id==='attention')return attention(span);
 if(id==='metric-scores')return metricScores(span);
 if(id==='table')return table(span);
 return '';
}
function render(){
 if(!model)return;
 stopCountUps();
 document.documentElement.dataset.theme=theme;
 const p=currentP(), l=getLayout(),name=p?(navMap[p.id]?.[1]||p.name):'Executive Overview';
 const selectedWorkspace=data.scopeFixtures?.workspaces.find(w=>w.id===workspace);
 const scopes=workspace==='all'?'Single workspace pilot':selectedWorkspace?.name||workspace;
 const source=model.syntheticFixture?'Independent synthetic scope fixture':data.sourceMode==='google-sheets'?'Google Sheets bridge':'Bundled Sheet snapshot';
 const menus=model.perspectives.map(p=>[p.id,navMap[p.id]?.[0]||'dashboard',navMap[p.id]?.[1]||p.name]);
 const nav=[['overview','dashboard','Executive Overview'],...menus].map(([id,ic,t])=>'<button class="nav-item '+(page===id?'active':'')+'" data-action="navigate" data-id="'+e(id)+'" title="'+e(t)+'" '+(page===id?'aria-current="page"':'')+'>'+icon(ic)+'<span>'+e(t)+'</span></button>').join('');
 $('#app').innerHTML='<div class="shell '+(collapsed?'collapsed':'')+'"><aside class="sidebar" aria-label="Executive perspectives"><div class="brand-row"><div class="brand-crop"><img class="logo" src="/assets/zeno-logo.webp" alt="ZENO · Post Quantum Clarity"></div></div><div class="side-label">Executive intelligence</div><nav class="nav-list">'+nav+'</nav><div class="side-footer"><div class="sidebar-info"><b>Dashboard v0.10</b><br>Model v0.01<br>' + model.metrics.length + '-metric pilot · synthetic data<br>Evidence-gated scoring</div>'+textBtn(collapsed?'Expand menu':'Collapse menu',collapsed?'right':'left','collapse')+'</div></aside><section class="workspace"><header class="topbar"><div class="topbar-left">'+iconBtn('Toggle navigation','menu','collapse')+'<div><div class="crumb">ZENO / Executive Intelligence · v0.10</div><h1>'+e(name)+'</h1></div></div><div class="top-actions"><div class="theme-toggle"><button class="icon-btn '+(theme==='light'?'current':'')+'" data-action="theme" data-id="light" aria-label="Light theme" aria-pressed="'+(theme==='light')+'">'+icon('sun')+'</button><button class="icon-btn '+(theme==='dark'?'current':'')+'" data-action="theme" data-id="dark" aria-label="Dark theme" aria-pressed="'+(theme==='dark')+'">'+icon('moon')+'</button></div><select class="select view-select" id="profile" aria-label="Dashboard layout">'+[['ciso','CISO view'],['board','Board briefing'],['migration','Migration review']].map(([k,n])=>'<option value="'+k+'" '+(profile===k?'selected':'')+'>'+n+'</option>').join('')+'</select>'+textBtn('Configure','sliders','customize',editing?'active':'')+'<div class="export-menu">'+textBtn('Export','export','export-menu','','aria-expanded="'+exporting+'"')+(exporting?'<div class="popover"><button data-action="export-csv">'+icon('export')+'Metric data (CSV)</button><button data-action="export-json">'+icon('export')+'Intelligence model (JSON)</button><button data-action="export-snapshot">'+icon('database')+'Source snapshot (JSON)</button><button data-action="print">'+icon('print')+'Print current view</button></div>':'')+'</div>'+textBtn(loading?'Refreshing…':'Refresh','refresh','refresh','primary',loading?'disabled':'')+'</div></header><main class="main '+(page==='overview'?'executive-overview':'')+'"><section class="intro"><div><h2>'+e(p?p.name:'Quantum readiness at a glance')+'</h2><p>'+e(p?p.question:'')+'</p></div><div class="meta"><span class="source-state"><i class="dot '+(data.stale?'stale':'')+'"></i>'+e(source)+' · '+(data.stale?'Stale':'Manual refresh')+'</span><span>As of '+e(dateLabel(model.asOf))+' · Snapshot '+e(syncTime(model.fetchedAt))+(data.lastCheckedAt?' · Checked '+e(syncTime(data.lastCheckedAt)):'')+'</span></div></section><section class="filters" aria-label="Assessment scope"><div class="filter"><label for="engagement">Engagement</label><select id="engagement"><option value="synthetic-fintech-client">Synthetic fintech client</option></select></div><div class="filter"><label for="workspace">Workspace</label><select id="workspace"><option value="all" '+(workspace==='all'?'selected':'')+'>SpectroPay (assessed workspace)</option>'+(data.scopeFixtures?.workspaces||[]).map(w=>'<option value="'+e(w.id)+'" '+(workspace===w.id?'selected':'')+'>'+e(w.name)+' (demo scenario)</option>').join('')+'</select></div><div class="filter"><label for="focus">Focus Area</label><select id="focus" '+(workspace==='all'?'disabled':'')+'><option value="all">All focus areas</option>'+(selectedWorkspace?.focusAreas||[]).map(({id:k,name:n})=>'<option value="'+k+'" '+(focus===k?'selected':'')+'>'+n+'</option>').join('')+'</select></div><div class="filter-status"><strong>'+e(scopes)+'</strong>'+ (workspace==='all'?'Sheet-derived workspace score':'Independent demo fixture')+'</div></section>'+(data.stale?'<div class="refresh-warning" role="alert">Refresh failed. Displaying the last valid snapshot. '+e(data.error)+'</div>':'')+(editing?'<section class="customize-bar"><div class="instruction"><strong>Arrange widgets</strong> · drag the header, use arrows, change width or hide. Layout saved locally for this view.</div>'+textBtn('Reset layout','refresh','reset')+(page==='overview'&&read('previousOverviewLayouts',{})[key()]?textBtn('Restore previous layout','left','restore-previous'):'')+textBtn('Done','check','customize','primary')+(l.some(x=>x[2])?'<div class="hidden-widgets"><span class="widget-sub">Hidden:</span>'+l.filter(x=>x[2]).map(x=>textBtn(widgetName(x[0]),'eye','restore','','data-id="'+e(x[0])+'"')).join('')+'</div>':'')+'</section>':'')+(isScopedEmpty()?'<div class="empty">'+icon('database')+'<h3>No separately assessed Focus Area data</h3><p>The Google Sheet currently supplies a single workspace snapshot. ZENO does not infer a Focus Area score from it. Select all focus areas to return to the assessed sample.</p>'+textBtn('All focus areas','left','clear-focus')+'</div>':'<section class="grid '+(editing?'customizing':'')+'" aria-label="Dashboard widgets">'+l.map(widgetHtml).join('')+(!l.some(x=>!x[2])?'<div class="empty" style="grid-column:span 12"><p>All widgets are hidden. Open Configure to restore them.</p></div>':'')+'</section>')+'<footer><span>Synthetic data · draft thresholds and weights · not a client or regulatory determination.'+(model.syntheticFixture?' Scope fixtures are independent and not additive to the SpectroPay workspace.':'')+'</span><span>Displayed values are rounded to whole numbers; calculations retain full precision. Missing evidence is not zero.</span></footer></main></section></div>';
 renderTable(); drawTrend(); startCountUps(); animateGauges=false;
}
function showMetric(id){
 const m=getMetric(id);if(!m)return;
 const item=(label,value,wide=false)=>'<div class="detail-entry '+(wide?'wide':'')+'"><label>'+e(label)+'</label><p>'+e(value===null||value===''?'Not available':typeof value==='number'?integer(value):value)+'</p></div>';
 const dialog=$('#detail');
 dialog.innerHTML='<div class="detail-head"><div><div class="crumb">'+e(m.id)+' · '+e(m.perspectiveId)+'</div><h2 id="detail-title">'+e(metricTitle(m))+'</h2></div>'+iconBtn('Close details','close','close-detail')+'</div><div class="detail-body"><div class="detail-hero"><div><div class="kpi-value">'+e(val(m,false))+'</div><span class="widget-sub">Raw metric value'+(m.unit==='percent'?' (%)':'')+'</span></div>'+pill(m.status)+'</div><div class="detail-grid">'+item('Executive question',m.question,true)+item('Evidence coverage',pct(m.coverage))+item('Evidence gate',m.evidenceGate)+item('Observed score (%)',score(m.observedScore))+item('Eligible weighted contribution',score(m.weightedScore))+item('Numerator',m.numerator)+item('Denominator',m.denominator)+item('Assessed / eligible', (m.assessed??'n.a.')+' / '+(m.eligible??'n.a.'))+item('Minimum coverage / max age',pct(m.minCoverage)+' / '+(m.maxAge??'n.a.')+' days')+item('Evidence date',dateLabel(m.evidenceDate))+item('Metric weighting',pct(m.weight))+item('Source module',m.sourceModule)+item('Grain / dedup key',m.grain+' / '+m.deduplicationKey)+item('Numerator definition',m.numeratorDefinition,true)+item('Denominator definition',m.denominatorDefinition,true)+item('Source mapping status',m.mappingStatus,true)+item('Evidence / test note',m.testNote,true)+item('Drill-down dimensions',m.drillDimensions,true)+'</div></div><div class="detail-foot">Synthetic test data. Observed scores from evidence-gated metrics are not eligible for aggregation until Ready.</div>';
 dialog.showModal();
}
function download(name,content,type){const blob=new Blob([content],{type});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),2000)}
function csvField(x){if(x==null)return '';let s=String(x);if(typeof x==='string'&&/^[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"'}
function exportData(type){
 exporting=false; const ms=currentMetrics(),scope={...model.scope};
 if(type==='csv'){
   const keys=['id','perspectiveId','name','type','unit','value','numerator','denominator','assessed','eligible','coverage','observedScore','evidenceGate','status','weight','weightedScore','sourceModule','evidenceDate','mappingStatus','grain','deduplicationKey','testNote'];
   const extra=['assessment_date','engagement_id','workspace_id','focus_area_id','synthetic','assessment_level','engagement_aggregated'];
   const rows=[keys.concat(extra).join(','),...ms.map(m=>keys.map(k=>csvField(m[k])).concat([model.asOf,scope.engagementId,scope.workspaceId,scope.focusAreaId,true,scope.assessmentLevel,scope.engagementAggregated].map(csvField)).join(','))];
   download('ZENO-'+page+'-metrics.csv','\uFEFF'+rows.join('\r\n'),'text/csv;charset=utf-8');
 }else{
   const out={schema:model.schema,source:model.source,dataset:model.dataset,asOf:model.asOf,fetchedAt:model.fetchedAt,synthetic:true,scope,sourceScope:model.sourceScope,view:page,overall:page==='overview'&&!isScopedEmpty()?model.overall:null,perspectives:isScopedEmpty()?[]:model.perspectives.filter(p=>page==='overview'||p.id===page),metrics:ms,widgets:model.widgets.filter(w=>ms.some(m=>m.id===w.metric_id)||page==='overview'&&w.metric_id==='All perspectives'),illustrativeHistory:page==='overview'&&!isScopedEmpty()?illustrativeHistory():null,layout:{profile,theme,widgets:getLayout()}};
   download('ZENO-'+page+'-intelligence.json',JSON.stringify(out,null,2),'application/json');
 }
 render();toast('Exported '+ms.length+' metrics for the current view.');
}
async function doRefresh(){
 if(loading)return;loading=true;render();
 try{const res=await fetch('/api/refresh',{method:'POST',cache:'no-store'});const next=await res.json();if(next.model){data=next;chooseScope();}if(!res.ok)toast('Refresh failed; last valid snapshot retained.');else toast(next.sourceMode==='google-sheets'?'Google Sheet refreshed successfully.':'Local Sheet snapshot reloaded. Configure Google Sheets access for live refresh.');}
 catch(err){data={...data,stale:true,error:'Dashboard server not reachable'};toast('Refresh failed; last valid snapshot retained.')}
 finally{loading=false;render()}
}
document.addEventListener('click',async ev=>{
 const b=ev.target.closest('[data-action]');const sort=ev.target.closest('[data-sort]');
 if(sort){const k=sort.dataset.sort;sortDir=sortKey===k?-sortDir:1;sortKey=k;renderTable();return}
 if(!b){if(exporting&&!ev.target.closest('.export-menu')){exporting=false;render()}return}
 const a=b.dataset.action,id=b.dataset.id;
 if(a==='navigate'){animateGauges=true;page=id;search='';statusFilter='all';render();window.scrollTo({top:0})}
 else if(a==='collapse'){collapsed=!collapsed;write('collapsed',collapsed);render()}
 else if(a==='theme'){theme=id;write('theme',theme);render()}
 else if(a==='customize'){editing=!editing;render()}
 else if(a==='toggle-attention'){showAllAttention=!showAllAttention;render()}
 else if(a==='restore-previous'){const previous=read('previousOverviewLayouts',{})[key()];if(previous){const base=baseLayout(),restored=previous.filter(x=>base.some(b=>b[0]===x[0]));for(const w of base)if(!restored.some(x=>x[0]===w[0]))restored.push([w[0],w[1],true]);setLayout(restored);toast('Previous overview layout restored.')}}
 else if(a==='clear-focus'){focus='all';chooseScope();render()}
 else if(a==='refresh')doRefresh();
 else if(a==='export-menu'){exporting=!exporting;render()}
 else if(a==='export-csv')exportData('csv');
 else if(a==='export-json')exportData('json');
 else if(a==='export-snapshot'){try{const r=await fetch('/api/source-snapshot');if(!r.ok)throw Error();download('ZENO-sheet-snapshot.json',JSON.stringify(await r.json(),null,2),'application/json');toast('Source snapshot exported.')}catch{toast('Source snapshot is unavailable.')}exporting=false;render()}
 else if(a==='print'){exporting=false;render();window.print()}
 else if(a==='help'){const dialog=$('#detail');dialog.innerHTML='<div class="detail-head"><h2 id="detail-title">'+e(b.dataset.title)+'</h2>'+iconBtn('Close details','close','close-detail')+'</div><div class="detail-body"><p>'+e(b.dataset.info)+'</p></div>';dialog.showModal()}
 else if(a==='metric')showMetric(id);
 else if(a==='close-detail')$('#detail').close();
 else if(a==='reset'){delete layouts[key()];write('layouts',layouts);render();toast('Default layout restored.')}
 else if(a==='hide'||a==='restore'||a==='move'){
   const l=getLayout(),i=l.findIndex(x=>x[0]===id);if(i<0)return;
   if(a==='hide'||a==='restore')l[i][2]=a==='hide';
   else {const next=i+Number(b.dataset.dir);if(next>=0&&next<l.length)[l[i],l[next]]=[l[next],l[i]]}
   setLayout(l);
 }
});
document.addEventListener('input',ev=>{if(ev.target.id==='metric-search'){search=ev.target.value;renderTable()}});
document.addEventListener('change',ev=>{
 const t=ev.target;if(t.id==='workspace'){workspace=t.value;focus='all';chooseScope();render()}
 else if(t.id==='focus'){focus=t.value;chooseScope();render()}
 else if(t.id==='profile'){profile=t.value;write('profile',profile);render()}
 else if(t.id==='metric-status'){statusFilter=t.value;renderTable()}
 else if(t.dataset.width){const l=getLayout(),item=l.find(x=>x[0]===t.dataset.width);if(item){item[1]=Number(t.value);setLayout(l)}}
});
document.addEventListener('keydown',ev=>{if(ev.target.matches('[data-sort]')&&(ev.key==='Enter'||ev.key===' ')){ev.preventDefault();ev.target.click()}});
document.addEventListener('dragstart',ev=>{const header=ev.target.closest('[data-drag]');if(!header||!editing)return;dragId=header.dataset.drag;ev.dataTransfer.setData('text/plain',dragId);ev.dataTransfer.effectAllowed='move';header.closest('.widget').classList.add('dragging')});
document.addEventListener('dragover',ev=>{const target=ev.target.closest('[data-widget]');if(!dragId||!target||target.dataset.widget===dragId)return;ev.preventDefault();document.querySelectorAll('.drag-over').forEach(el=>el.classList.remove('drag-over'));target.classList.add('drag-over')});
document.addEventListener('drop',ev=>{const target=ev.target.closest('[data-widget]');if(!dragId||!target)return;ev.preventDefault();const l=getLayout(),start=l.findIndex(x=>x[0]===dragId),end=l.findIndex(x=>x[0]===target.dataset.widget);if(start>=0&&end>=0&&start!==end){const [item]=l.splice(start,1);l.splice(end,0,item);dragId=null;setLayout(l)}});
document.addEventListener('dragend',()=>{dragId=null;document.querySelectorAll('.dragging,.drag-over').forEach(el=>el.classList.remove('dragging','drag-over'))});
window.addEventListener('resize',()=>{drawTrend()});
(async()=>{try{const res=await fetch('/api/data',{cache:'no-store'});if(!res.ok)throw Error('Server returned '+res.status);data=await res.json();chooseScope();render()}catch(err){$('#app').innerHTML='<main class="boot"><img src="/assets/zeno-logo.webp" alt="ZENO"><h2>Unable to load dashboard</h2><p>'+e(err.message)+'</p><p>Start the local dashboard server and reload this page.</p></main>'}})();
