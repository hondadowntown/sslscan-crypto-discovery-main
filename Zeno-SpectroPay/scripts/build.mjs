// Standalone build writes frontend/dist. The main ZENO app sets SP_BASE and SP_API to serve this app under a sub path.
import {readFile as read,writeFile} from 'node:fs/promises';
const out=process.env.SP_OUT||'frontend/dist',base=process.env.SP_BASE||'',api=process.env.SP_API||'';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
const logo=await readFile('frontend/public/zeno-logo.webp');
if(createHash('sha256').update(logo).digest('hex')!=='37c8b03d1ddbeaeea4792b3fbd8f745f5dd8110f4c18753bb7ff8fd538aac8c4'||!(await readFile('frontend/src/main.tsx','utf8')).includes('src="/zeno-logo.webp"')) throw Error('Restore the approved ZENO logo before building.');
import {build} from 'esbuild';import {mkdir,copyFile,cp} from 'node:fs/promises';
await mkdir(out,{recursive:true});await build({entryPoints:['frontend/src/main.tsx'],bundle:true,outdir:out+'/assets',minify:true,sourcemap:!base,target:'es2022',define:{'process.env.NODE_ENV':'"production"',__SP_EMBED__:base?JSON.stringify({base,api}):'null'}});await copyFile('frontend/index.html',out+'/index.html');await cp('frontend/public',out,{recursive:true});
if(base){const html=await read(out+'/index.html','utf8');await writeFile(out+'/index.html',html.replaceAll('="/assets/','="'+base+'assets/'));
 const lab=out+'/guidance-lab/index.html';await writeFile(lab,(await read(lab,'utf8')).replace('href="/"','href="../"'));}
console.log('Built ZENO');
