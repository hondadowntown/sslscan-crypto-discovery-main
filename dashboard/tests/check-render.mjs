import assert from 'node:assert/strict';
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import vm from 'node:vm';
import {normalizeSnapshot} from '../model.mjs';
import {buildDemoScopes} from '../fixtures.mjs';
const raw=JSON.parse(await readFile(new URL('../data/sheet-snapshot.json',import.meta.url),'utf8')),sp=normalizeSnapshot(raw);
const state={model:sp,scopeFixtures:buildDemoScopes(sp),sourceMode:'local-snapshot',stale:false,lastCheckedAt:null};
const byId={};
for(const k of ['#app','#toast','#detail','#table-rows','#row-count'])byId[k]={innerHTML:'',textContent:'',dataset:{},classList:{add(){},remove(){}},showModal(){this.open=true},close(){this.open=false}};
const ls=new Map(),listeners={};
// Emulate a v0.02 saved layout with radar visible, plus independently saved settings.
ls.set('zeno.exec.layouts',JSON.stringify({
 'ciso:overview':[['hero',12,false],...['VIS-001','PRO-001','BIM-001','MIG-002'].map(id=>['metric:'+id,3,false]),['perspectives',7,false],['radar',5,false],['trend',7,false],['evidence',5,false],['attention',12,false],['table',12,false]]
}));
const context=vm.createContext({
 document:{querySelector:k=>byId[k]||null,documentElement:{dataset:{}},addEventListener:(k,fn)=>listeners[k]=fn,querySelectorAll:()=>[]},
 window:{addEventListener(){},scrollTo(){},devicePixelRatio:1,print(){}},
 localStorage:{getItem:k=>ls.get(k)||null,setItem:(k,v)=>ls.set(k,v)},
 fetch:async()=>({ok:true,json:async()=>structuredClone(state)}),
 console, setTimeout:()=>1, clearTimeout:()=>{}, Date, Intl, Math, Blob, URL
});
vm.runInContext(await readFile(new URL('../public/app.js',import.meta.url),'utf8'),context);
await new Promise(resolve=>setImmediate(resolve));
const click=async(action,id='',other={})=>listeners.click({target:{closest:q=>q==='[data-action]'?{dataset:{action,id,...other}}:null}});
const change=(id,value,dataset={})=>listeners.change({target:{id,value,dataset}});
const html=()=>byId['#app'].innerHTML;
assert.match(html(),/class="dial-number"[^>]*>61<\/text>/);
assert.match(html(),/class="dial-number"[^>]*data-count-to="61" data-count-duration="3080" data-count-mode="segments"/);
assert.equal((html().match(/data-count-mode="segments"/g)||[]).length,12);
assert.equal((html().match(/data-count-mode="needle"/g)||[]).length,9); // one true zero
assert.match(html(),/data-count-to="60" data-count-duration="3052" data-count-mode="segments"/);
assert.match(html(),/data-count-to="15" data-count-duration="3400" data-count-mode="needle"/);
assert.equal(vm.runInContext('countReading(60,1526,3052,"segments")',context),30);
assert.equal(vm.runInContext('countReading(60,3052,3052,"segments")',context),60);
assert.equal(vm.runInContext('countReading(15,3400,3400,"needle")',context),15);
assert(vm.runInContext('countReading(60,1700,3400,"needle")',context)>30);
assert.equal(vm.runInContext('countReading(60,0,3400,"needle")',context),0);
// Exercise the frame loop with deterministic clock ticks and reduced-motion settings.
const frames=new Map();let nextFrame=0;
const elements=[{dataset:{countTo:'60',countDuration:'3052',countMode:'segments'},textContent:'60'},{dataset:{countTo:'15',countDuration:'3400',countMode:'needle'},textContent:'15'}];
context.document.querySelectorAll=q=>q==='[data-count-to]'?elements:[];
context.window.requestAnimationFrame=fn=>{frames.set(++nextFrame,fn);return nextFrame};
context.window.cancelAnimationFrame=id=>frames.delete(id);
context.window.matchMedia=()=>({matches:false});
const advance=t=>{const callbacks=[...frames.values()];frames.clear();callbacks.forEach(fn=>fn(t));};
vm.runInContext('animateGauges=true; startCountUps()',context);
assert.deepEqual(elements.map(x=>x.textContent),['0','0']);
advance(100);advance(1626);
assert.equal(elements[0].textContent,'30');assert(Number(elements[1].textContent)>7&&Number(elements[1].textContent)<15);
advance(3500);assert.deepEqual(elements.map(x=>x.textContent),['60','15']);assert.equal(frames.size,0);
context.window.matchMedia=()=>({matches:true});
vm.runInContext('startCountUps()',context);assert.equal(frames.size,0);assert.deepEqual(elements.map(x=>x.textContent),['60','15']);
context.window.matchMedia=()=>({matches:false});
vm.runInContext('startCountUps(); stopCountUps(); animateGauges=false',context);assert.equal(frames.size,0);
context.document.querySelectorAll=()=>[];

assert.match(html(),/Medium readiness/);
assert.match(html(),/SpectroPay Quantum Readiness/);
assert.equal((html().match(/class="full-tick /g)||[]).length,100);
assert.match(html(), /--tick-delay:2772ms/);
const css=await readFile(new URL('../public/styles.css',import.meta.url),'utf8');
assert.match(css,/instrument-light 1\.4s/);
assert.match(css,/instrument-sweep 3400ms/);
assert.match(css,/meter-illuminate 1400ms/);
assert.match(css,/prefers-reduced-motion:reduce.*meter-motion \.meter-lit\{animation:none/);
assert.equal((html().match(/class="segmented-meter [^"]*meter-motion"/g)||[]).length,11);
assert.match(html(),/class="meter-cell meter-lit" style="--mix:100%;--tick-delay:0ms"/);
assert.match(html(),/class="meter-cell meter-lit" style="--mix:[0-9]+%;--tick-delay:28ms"/);
assert.match(css,/prefers-reduced-motion:reduce/);
assert.equal((html().match(/class="half-tick /g)||[]).length,1000);
assert.equal((html().match(/class="gauge-band"/g)||[]).length,30);
assert.match(html(),/Executive balanced scorecard \(%\)/);
assert.match(html(),/16 \/ 16/);
assert.equal((html().match(/data-widget=/g)||[]).length,6);
assert.doesNotMatch(html(),/data-widget="(?:radar|table|trend|evidence|metric:VIS-001)"/);
assert.match(html(),/style="--span:7" data-widget="perspectives"/);
assert.match(html(),/Dashboard v0.10/);
assert.match(html(),/shell collapsed/);
assert.match(html(),/Synthetic fintech client/);
assert.match(html(),/SpectroPay \(assessed workspace\)/);
assert.match(html(),/Sheet-derived workspace score/);
assert.doesNotMatch(html(),/Consolidated engagement/);
assert.equal((html().match(/class="scorecard-tile /g)||[]).length,8);
for(const p of sp.perspectives)assert(html().includes('class="scorecard-name">'+p.name));
assert.equal((html().match(/class="attention-gauge-card"/g)||[]).length,10);
assert.match(html(),/Top 10 concerns/);
assert.match(html(),/Validated risk treatment closure \(KPI\)/);
assert.match(html(),/Quantum-vulnerable implementation rate \(KRI\)/);
assert.match(html(),/Business exposure \(KRI\) \(%\)/);
assert.match(html(),/Migration performance \(KPI\) \(%\)/);
assert.match(html(),/Regulatory assurance \(KPI\) \(%\)/);
assert.match(html(),/Composite KPI\/KRI scores/);
for(const m of sp.metrics){
 assert.equal(vm.runInContext('metricTitle(getMetric('+JSON.stringify(m.id)+'))',context),m.name+' ('+m.type+')');
}

assert.match(html(),/data-widget="business"/);
assert.match(html(),/data-widget="migration-summary"/);
assert.match(html(),/data-widget="regulatory-summary"/);
assert.match(html(),/SpectroPay Quantum Readiness \(%\)/);
assert.match(html(),/Executive attention \(%\)/);
assert.equal((html().match(/class="meter-cell(?: meter-lit)?"/g)||[]).length,1100);
assert.equal((html().match(/data-segments="100"/g)||[]).length,11);
for(const [id,metric,value] of [['business','BIM-001',60],['migration-summary','MIG-001',67],['regulatory-summary','REG-001',78]]){
 const card=html().match(new RegExp('data-widget="'+id+'"[\\s\\S]*?</article>'))?.[0];
 assert(card);
 assert.match(card, new RegExp('class="outcome-number [^"]+"[^>]*>'+value+'</button>'));
 assert.match(card,new RegExp('data-lit="'+value+'"'));
 assert.equal((card.match(/class="meter-cell meter-lit"/g)||[]).length,value);
 assert.equal((card.match(/class="meter-cell(?: meter-lit)?"/g)||[]).length,100);
 assert.doesNotMatch(card,/half-gauge|gauge-needle|outcome-gauge/);
}
for(const m of html().matchAll(/class="half-number [^"]+"[^>]*>([^<]+)<\/text>/g))assert.match(m[1],/^\d+$/);
for(const m of html().matchAll(/class="scorecard-measure"><strong[^>]*>([^<]+)<\/strong>/g))assert.match(m[1],/^\d+$/);
assert.equal(vm.runInContext('model.overall.score',context),sp.overall.score);
assert.equal(vm.runInContext('pctNumber(0.6667)',context),'67');
assert.equal(vm.runInContext('segmentedMeter(null,"Withheld")',context).match(/data-lit="(\d+)"/)[1],'0');
assert.equal(vm.runInContext('segmentedMeter(100,"Low priority")',context).match(/data-lit="(\d+)"/)[1],'100');

assert.match(html(),/data-gauge-id="BIM-001" data-gauge-value="60"/);
assert.match(html(),/data-gauge-id="MIG-002" data-gauge-value="0"/);
assert.deepEqual(JSON.parse(ls.get("zeno.exec.layouts")),{});
assert(JSON.parse(ls.get("zeno.exec.previousOverviewLayouts"))["ciso:overview"].some(x=>x[0]==="radar"));
assert.equal(vm.runInContext('attentionCandidates()[0].id',context),'MIG-002');
assert.equal(vm.runInContext('gaugeBands(limits("BIM-001"),"lower")[0][1]',context),15);
assert.equal(vm.runInContext('gaugeBands(limits("BIM-001"),"lower")[1][1]',context),40);
assert.equal(vm.runInContext('readiness(85,limits("OVERALL"))',context),'High readiness');
assert.equal(vm.runInContext('readiness(59.9,limits("OVERALL"))',context),'Low readiness');
await click('help','',{title:'Executive attention',info:'Ranking explanation'});
assert(byId['#detail'].open);assert.match(byId['#detail'].innerHTML,/Ranking explanation/);await click('close-detail');
const out=process.env.ZENO_TEST_OUTPUT;
if(out){await mkdir(out,{recursive:true});await writeFile(out+'/overview-dark.html',html());}
await click('theme','light');assert.equal(context.document.documentElement.dataset.theme,'light');
await click('theme','dark');
await click('customize');assert.match(html(),/Arrange widgets/);
assert.match(html(),/Restore previous layout/);
await click('restore','metric:VIS-001');
change('',"4",{width:"metric:VIS-001"});
assert.match(html(),/style="--span:4" data-widget="metric:VIS-001"/);
await click('hide','metric:VIS-001');assert.doesNotMatch(html(),/data-widget="metric:VIS-001"/);
await click('restore','metric:VIS-001');assert.match(html(),/data-widget="metric:VIS-001"/);
await click('move','metric:VIS-001',{dir:'-1'});assert(html().indexOf('data-widget="metric:VIS-001"')<html().indexOf('data-widget="regulatory-summary"'));
await click('reset');await click('customize');
assert.match(ls.get('zeno.exec.layouts'),/\{\}/);
for(const p of sp.perspectives){await click('navigate',p.id);assert(html().includes(p.name));assert.equal((html().match(/data-widget=/g)||[]).length,8);if(out)await writeFile(out+'/'+p.id+'.html',html());}
await click('navigate','BIM');
await click('metric','BIM-002');assert(byId['#detail'].open);assert.match(byId['#detail'].innerHTML,/HNDL exposure rate \(KRI\)/);assert.match(byId['#detail'].innerHTML,/Ready/);assert.match(byId['#detail'].innerHTML,/86%/);
await click('close-detail');assert(!byId['#detail'].open);
change('workspace','payments');change('focus','crypto');
assert.match(html(),/Independent synthetic scope fixture/);
assert.match(html(),/Score withheld/);
assert.match(html(),/Low coverage/);
assert.equal((html().match(/data-widget=/g)||[]).length,8);
await click('navigate','overview');
assert.match(html(),/Payment platform \/ Cryptographic discovery Quantum Readiness/);
assert.match(html(),/data-gauge-id="REG-001" data-gauge-value="withheld"/);
assert.match(html(),/Score withheld/);
await click('navigate','BIM');
await click('clear-focus');
assert.match(html(),/Independent synthetic scope fixture/);
assert.equal((html().match(/data-widget=/g)||[]).length,8);
change('workspace','all');
await click('navigate','overview');
change('profile','board');assert.doesNotMatch(html(),/data-widget="table"|data-widget="radar"/);assert.match(html(),/style="--span:7" data-widget="perspectives"/);
change('profile','migration');assert.doesNotMatch(html(),/data-widget="radar"/);assert.match(html(),/style="--span:7" data-widget="perspectives"/);
change('profile','ciso');assert.doesNotMatch(html(),/data-widget="table"/);
await click('collapse');assert.doesNotMatch(html(),/shell collapsed/);
await click('collapse');
console.log('9 view render and state checks passed (DOM-free harness): dark/light, configure, hide, restore, move, synthetic scope selection, drilldown, profiles and collapse.');
