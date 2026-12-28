import assert from 'node:assert/strict';
import {mkdtemp,cp,readFile,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawn} from 'node:child_process';
const root=path.dirname(fileURLToPath(new URL('../server.mjs',import.meta.url)));
const dir=await mkdtemp(path.join(tmpdir(),'zeno-server-test-'));
const port=18789;
let server;
try{
 for(const entry of ['server.mjs','model.mjs','fixtures.mjs','data','public'])await cp(path.join(root,entry),path.join(dir,entry),{recursive:true});
 const env={...process.env,ZENO_DASHBOARD_PORT:String(port)};delete env.GOOGLE_APPLICATION_CREDENTIALS;
 server=spawn(process.execPath,['server.mjs'],{cwd:dir,env,stdio:['ignore','pipe','pipe']});
 const base='http://127.0.0.1:'+port;
 let started=false;for(let i=0;i<50;i++){try{const r=await fetch(base+'/api/data');if(r.ok){started=true;break}}catch{}await new Promise(r=>setTimeout(r,100));}
 assert(started);
 const initial=await(await fetch(base+'/api/data')).json();assert.equal(initial.model.metrics.length,24);assert.equal(initial.model.overall.score,61.18948412698414);
 assert.equal(Object.keys(initial.scopeFixtures.models).length,8);
 assert.equal(initial.scopeFixtures.models['payments:all'].overall.readyMetrics,16);
 assert.equal(initial.scopeFixtures.models['payments:crypto'].overall.score,null);
 assert(initial.scopeFixtures.models['settlement:architecture'].overall.score>=85);
 for(const f of ['/','/app.js','/styles.css','/assets/zeno-logo.webp','/api/source-snapshot']){const r=await fetch(base+f);assert(r.ok,f)}
 assert.equal((await fetch(base+'/server.mjs')).status,404);
 const p=path.join(dir,'data','sheet-snapshot.json'),original=await readFile(p,'utf8');
 const updated=JSON.parse(original);updated.fetchedAt='2026-12-25T15:00:00Z';
 await writeFile(p,JSON.stringify(updated));
 const r=await fetch(base+'/api/refresh',{method:'POST'});assert(r.ok);const success=await r.json();assert.equal(success.model.fetchedAt,updated.fetchedAt);assert(success.lastCheckedAt);
 await writeFile(p,'{}');const failure=await fetch(base+'/api/refresh',{method:'POST'});assert.equal(failure.status,502);const stale=await failure.json();assert(stale.stale);assert.equal(stale.model.fetchedAt,updated.fetchedAt);assert.equal(stale.model.metrics.length,24);
 await writeFile(p,original);assert((await fetch(base+'/api/refresh',{method:'POST'})).ok);
 console.log('Server checks pass: static assets, scope fixtures, evaluated snapshot, manual reload, stale fallback, recovery.');
}finally{if(server)server.kill();await rm(dir,{recursive:true,force:true})}
