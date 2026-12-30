import {build} from 'esbuild';
import {createRequire} from 'node:module';
import {writeFile,unlink} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const require=createRequire(import.meta.url);
const React=require('react'),{renderToStaticMarkup}=require('react-dom/server');
const tmp=new URL('../.ace-collapse-check.cjs',import.meta.url);
const bundle=await build({entryPoints:['frontend/src/VisualDIW.tsx'],bundle:true,write:false,platform:'node',format:'cjs',external:['react','react-dom'],loader:{'.css':'empty'}});
await writeFile(tmp,bundle.outputFiles[0].contents);
try{
 const {AceSubdomain,toggleAceSubdomain,aceEndpointMap,visibleAceFlows}=require(fileURLToPath(tmp));
 const group={id:'SD-MOBILE',name:'Mobile Apps',domain:'Applications',workspaceId:'W1'};
 const another={id:'SD-TWO',name:'Web Apps',domain:'Applications',workspaceId:'W1'};
 const area='FA-1';
 const component=(id,g,domain='Applications')=>({id,domain,scopeContext:{[area]:{subdomainId:g}}});
 const elements=[component('EL-1',group.id),component('EL-2',group.id),component('EL-3',another.id),component('LB','', 'Networks')];
 const relationships=[{id:'R-INTERNAL',source:'EL-1',target:'EL-2'},{id:'R-OUT',source:'EL-1',target:'LB'},{id:'R-IN',source:'LB',target:'EL-2'},{id:'R-OTHER',source:'EL-2',target:'EL-3'}];
 const original=JSON.stringify({elements,relationships});
 let state={};
 const props=()=>({group,count:2,collapsed:(state[area]||[]).includes(group.id),onToggle:()=>{state=toggleAceSubdomain(state,area,group.id)},children:React.createElement('div',{},React.createElement('button',{'data-diw-element':'EL-1'},'iOS App'),React.createElement('button',{'data-diw-element':'EL-2'},'Android App'),React.createElement('button',{},'+ Element'))});
 const render=()=>renderToStaticMarkup(React.createElement(AceSubdomain,props()));
 let html=render();assert(html.includes('aria-expanded="true"'));assert(html.includes('iOS App'));assert(html.includes('Android App'));
 // Invoke the actual header handler. It must stop event propagation and toggle only view state.
 let stopped=false;AceSubdomain(props()).props.children[0].props.onClick({stopPropagation(){stopped=true}});
 assert(stopped);assert.deepEqual(state[area],[group.id]);
 html=render();assert(html.includes('aria-expanded="false"'));assert(html.includes('data-diw-anchor="subdomain:SD-MOBILE"'));assert(html.includes('Mobile Apps'));assert(!html.includes('iOS App'));assert(!html.includes('Android App'));assert(!html.includes('+ Element'));
 const endpoints=aceEndpointMap(elements,[group,another],area,state[area]);assert.equal(endpoints['EL-1'],'subdomain:SD-MOBILE');assert.equal(endpoints['EL-2'],'subdomain:SD-MOBILE');assert.equal(endpoints['EL-3'],'EL-3');assert.equal(endpoints.LB,'LB');
 assert.deepEqual(visibleAceFlows(relationships,endpoints).map(r=>r.id),['R-OUT','R-IN','R-OTHER']);
 const two=aceEndpointMap(elements,[group,another],area,[group.id,another.id]);assert.equal(two['EL-3'],'subdomain:SD-TWO');assert(visibleAceFlows(relationships,two).some(r=>r.id==='R-OTHER'));
 AceSubdomain(props()).props.children[0].props.onClick({stopPropagation(){}});
 html=render();assert(html.includes('aria-expanded="true"'));assert(html.includes('iOS App'));assert.equal(visibleAceFlows(relationships,aceEndpointMap(elements,[group,another],area,state[area])).length,4);
 assert.deepEqual(toggleAceSubdomain({[area]:[group.id]},'FA-2',group.id),{[area]:[group.id],'FA-2':[group.id]});
 assert.equal(JSON.stringify({elements,relationships}),original);
 console.log('Actual collapse header callback, expanded/collapsed rendering, count and retained header, hidden internals, external flow anchors, reopening and scope isolation passed.');
}finally{await unlink(tmp)}
