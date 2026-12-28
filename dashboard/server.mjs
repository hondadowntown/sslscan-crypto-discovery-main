import http from 'node:http';
import {readFile,writeFile,rename} from 'node:fs/promises';
import {createSign} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {normalizeSnapshot,SHEET_ID,RANGES} from './model.mjs';
import {buildDemoScopes} from './fixtures.mjs';

const root=path.dirname(fileURLToPath(import.meta.url));
const snapshotPath=path.join(root,'data','sheet-snapshot.json');
const cachePath=path.join(root,'data','last-refresh.json');
const credentialPath=process.env.GOOGLE_APPLICATION_CREDENTIALS;
const sourceMode=credentialPath?'google-sheets':'local-snapshot';
const port=Number(process.env.ZENO_DASHBOARD_PORT||8787);
let raw,model,refreshError=null,refreshing=null,lastCheckedAt=null;
const replaceModel=x=>{const next=normalizeSnapshot(x);raw=x;model=next;refreshError=null};
async function loadLocal(){return JSON.parse(await readFile(snapshotPath,'utf8'))}
if(sourceMode==='google-sheets'){
  try{replaceModel(JSON.parse(await readFile(cachePath,'utf8')))}catch{replaceModel(await loadLocal())}
}else replaceModel(await loadLocal());
const b64=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
async function googleSnapshot(){
  const c=JSON.parse(await readFile(credentialPath,'utf8'));
  if(!c.client_email||!c.private_key)throw Error('Invalid Google service-account credential file');
  const now=Math.floor(Date.now()/1000);
  const claim=b64({alg:'RS256',typ:'JWT'})+'.'+b64({iss:c.client_email,scope:'https://www.googleapis.com/auth/spreadsheets.readonly',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600});
  const signature=createSign('RSA-SHA256').update(claim).end().sign(c.private_key).toString('base64url');
  const tokenRes=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion:claim+'.'+signature}),signal:AbortSignal.timeout(12000)});
  if(!tokenRes.ok)throw Error('Google authentication failed (HTTP '+tokenRes.status+'). Check the service-account credential.');
  const {access_token}=await tokenRes.json();
  const sheetId=process.env.ZENO_SHEET_ID||SHEET_ID;
  const q=new URLSearchParams({valueRenderOption:'UNFORMATTED_VALUE',dateTimeRenderOption:'SERIAL_NUMBER'});
  for(const range of RANGES)q.append('ranges',range);
  const res=await fetch('https://sheets.googleapis.com/v4/spreadsheets/'+encodeURIComponent(sheetId)+'/values:batchGet?'+q,{headers:{authorization:'Bearer '+access_token},signal:AbortSignal.timeout(15000)});
  if(!res.ok)throw Error('Google Sheets read failed (HTTP '+res.status+'). Enable the Sheets API and share the model with the service account as Viewer.');
  const data=await res.json();
  return {schema:'zeno-sheet-snapshot/1',fetchedAt:new Date().toISOString(),source:'ZENO Executive Intelligence Model',sheetUrl:'https://docs.google.com/spreadsheets/d/'+sheetId+'/edit',scope:raw.scope,valueRanges:data.valueRanges};
}
async function persist(x){await writeFile(cachePath+'.tmp',JSON.stringify(x,null,2),'utf8');await rename(cachePath+'.tmp',cachePath)}
async function refresh(){
  if(refreshing)return refreshing;
  refreshing=(async()=>{
    try{
      const next=sourceMode==='google-sheets'?await googleSnapshot():await loadLocal();
      normalizeSnapshot(next); if(sourceMode==='google-sheets')await persist(next);
      replaceModel(next); lastCheckedAt=new Date().toISOString(); return true;
    }catch(e){refreshError=e.message;return false}
  })();
  try{return await refreshing}finally{refreshing=null}
}
function state(){return {model,scopeFixtures:buildDemoScopes(model),sourceMode,stale:!!refreshError,error:refreshError,lastCheckedAt}}
function json(res,s,body){res.writeHead(s,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(body))}
const files={'/':'index.html','/index.html':'index.html','/styles.css':'styles.css','/app.js':'app.js','/assets/zeno-logo.webp':'assets/zeno-logo.webp'};
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.webp':'image/webp'};
const server=http.createServer(async(req,res)=>{
  try{
    const pathname=new URL(req.url,'http://localhost').pathname;
    if(req.method==='GET' && pathname==='/api/data')return json(res,200,state());
    if(req.method==='POST' && pathname==='/api/refresh'){const ok=await refresh();return json(res,ok?200:502,state())}
    if(req.method==='GET' && pathname==='/api/source-snapshot')return json(res,200,raw);
    if(req.method==='GET' && files[pathname]){
      const name=files[pathname];
      res.writeHead(200,{'Content-Type':mime[path.extname(name)],'Cache-Control':'no-cache','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"});
      return res.end(await readFile(path.join(root,'public',name)));
    }
    return json(res,404,{error:'Not found'});
  }catch(e){if(!res.headersSent)json(res,500,{error:'Dashboard request failed'});else res.end()}
});
server.listen(port,'127.0.0.1',()=>console.log('ZENO Executive Intelligence: http://127.0.0.1:'+port+' ('+sourceMode+')'));
