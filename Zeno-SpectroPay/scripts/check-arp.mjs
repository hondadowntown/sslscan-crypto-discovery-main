import {build} from 'esbuild';
import {createRequire} from 'node:module';
import {readFile,writeFile,unlink} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const require=createRequire(import.meta.url);
const React=require('react'),{renderToStaticMarkup}=require('react-dom/server');
const tmp=new URL('../.arp-check.cjs',import.meta.url);
const result=await build({entryPoints:['frontend/src/ArchnizantDiagram.tsx'],bundle:true,write:false,platform:'node',format:'cjs',external:['react','react-dom']});
await writeFile(tmp,result.outputFiles[0].contents);
try{
 const {ArchnizantDiagram,baselineLayout}=require(fileURLToPath(tmp));
 const data=JSON.parse(await readFile(new URL('../shared/archnizant-baselines.json',import.meta.url),'utf8'));
 const expected={enterprise:[15,39],external:[17,16],service:[15,33],'value-stream':[16,39]};
 const render=(p,rels=data.relationships,types=data.types)=>renderToStaticMarkup(React.createElement(ArchnizantDiagram,{perspective:p,relationships:rels,types}));
 for(const p of data.perspectives){
  const html=render(p),layout=baselineLayout(p),[domains,edges]=expected[p.id];
  assert.equal((html.match(/data-arp-domain=/g)||[]).length,domains);
  assert.equal((html.match(/data-arp-relationship=/g)||[]).length,edges);
  assert.equal(Object.keys(layout.edges).length,edges);
  assert(!html.includes('<img'));
  assert(!/<(?:text|title)\b[^>]*>[^<]*AEF-LOC-/i.test(html),'AEF references must not be visible as labels or tooltips');
  for(const r of data.relationships.filter(r=>r.perspectives.includes(p.id))){
   for(const v of r.provenance.filter(v=>v.perspective===p.id)){
    const e=layout.edges[v.drawing];assert.equal(e.source,r.source);assert.equal(e.target,r.target);assert(e.path.startsWith('M'));assert(e.arrow.endsWith('Z'));
   }
  }
  console.log(p.id,domains,'domains',edges,'directed vector connections');
 }
 const p=data.perspectives[0], rel=data.relationships.find(r=>r.perspectives.includes(p.id)), editedTypes=data.types.map(t=>t.id===rel.type?{...t,name:'new test verb'}:t);
 assert(render(p,data.relationships,editedTypes).includes('«new test verb»'));
 const disabled=data.relationships.map(r=>r.id===rel.id?{...r,active:false}:r);
 assert.equal((render(p,disabled).match(/data-arp-relationship=/g)||[]).length,38);
 const extra={...rel,id:'DR-EXTRA',source:p.nodes[0].id,target:p.nodes[1].id,provenance:[],perspectives:[p.id]};
 assert(render(p,[...data.relationships,extra]).includes('data-arp-relationship="DR-EXTRA"'));
 const edited={...p,nodes:p.nodes.map(n=>n.id==='AEF-LOC-0016'?{...n,parent:'AEF-LOC-0001'}:n)};
 assert.equal(baselineLayout(edited).nodes['AEF-LOC-0016'].parent,'AEF-LOC-0001');
 assert.equal((render(edited).match(/data-arp-domain=/g)||[]).length,15);
 console.log('Native chart responds to relationship names, disabled records, custom relationships and hierarchy changes.');
}finally{await unlink(tmp)}
