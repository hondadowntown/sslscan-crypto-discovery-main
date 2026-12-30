/* Optional maintainer check; normal guide opening does not require Node. */
const vm=require('vm'),fs=require('fs'),assert=require('assert'),path=require('path');
process.chdir(path.join(__dirname,'..'));
const c=vm.createContext({window:null,console});c.window=c;
const html=fs.readFileSync('index.html','utf8');
for(const [,src] of html.matchAll(/<script src="([^"]+)"/g)){
 assert(fs.existsSync(src),src);
 const js=fs.readFileSync(src,'utf8');new vm.Script(js,{filename:src});
 if(!src.endsWith('guide.js'))vm.runInContext(js,c,{filename:src});
}
const arts=c.ZENO.chapters.flatMap(x=>x.articles),ids=new Set(arts.map(a=>a.id));assert.equal(ids.size,arts.length);
const anchors=new Set([...arts.find(a=>a.id==='glossary').body.matchAll(/<dt id="([^"]+)"/g)].map(m=>m[1]));
for(const a of arts){
 assert(a.body.length>100,a.id);assert(a.title&&a.lede,a.id);
 for(const x of a.related||[])assert(ids.has(x),a.id+' -> '+x);
 for(const [,target,anchor] of a.body.matchAll(/href="#([^"/]+)(?:\/([^"]+))?"/g)){assert(ids.has(target),a.id+' -> '+target);if(target==='glossary'&&anchor)assert(anchors.has(anchor),anchor);}
 for(const [,src] of a.body.matchAll(/src="([^"]+)"/g))assert(fs.existsSync(src),src);
}
assert(fs.existsSync('assets/images/zeno-logo.webp'));
const metrics=arts.find(a=>a.id==='metric-catalogue').body;assert.equal((metrics.match(/<tr>/g)||[]).length,25);
console.log('Chapters:',c.ZENO.chapters.length,'Articles:',arts.length,'Glossary terms:',anchors.size,'Metrics: 24. All source references and content links valid.');
