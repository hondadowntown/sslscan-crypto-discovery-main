import {spawn,spawnSync} from 'node:child_process';
const result=spawnSync(process.execPath,['scripts/build.mjs'],{stdio:'inherit'});if(result.status)process.exit(result.status);const child=spawn(process.execPath,['server/index.js'],{stdio:'inherit'});process.on('SIGINT',()=>child.kill('SIGINT'));process.on('SIGTERM',()=>child.kill('SIGTERM'));child.on('exit',code=>process.exit(code||0));
