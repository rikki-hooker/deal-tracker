// Read-only prerequisite/config checks. Never installs packages or creates databases.
const {execFileSync}=require('node:child_process'),{localConfig}=require('../v061/local-config');
try{
 if(Number(process.versions.node.split('.')[0])!==22||process.env.TRACKER_MODE!=='standalone-fictional'||!(/^[a-f0-9]{64}$/.test(process.env.TRACKER_LOCAL_ACCESS_KEY||'')))throw Error();
 localConfig({...process.env,TRACKER_MODE:'dark'});
 for(const binary of ['psql','pg_dump','pg_restore','pg_dumpall'])if(!/\b16\./.test(execFileSync(binary,['--version'],{encoding:'utf8',timeout:5000})))throw Error();
 require.resolve('pg');
 console.log('Local prerequisites and configuration passed; no installation or database connection performed.');
}catch{console.error('Local preflight failed: review Node 22, PostgreSQL 16 tools, npm ci and private configuration.');process.exitCode=1}
