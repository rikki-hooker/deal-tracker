// Deliberately DARK. This entrypoint cannot mount FUB or browser routes.
// Future activation requires separate approval, provider attestation and code review.
const http=require('node:http'),{Pool}=require('pg'),{renderConfig}=require('./render-config'),{renderAdapter}=require('./render-adapter'),{operationalMonitor}=require('./monitor');
async function probePools(pools){
 const results=await Promise.all(Object.entries(pools).map(async ([role,pool])=>{
  try{const r=await pool.query("SELECT current_user AS login,current_database() AS db,rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user");const x=r.rows[0];if(x?.login!=='tracker_staging_'+role||x.db!=='tracker_staging'||x.rolsuper||x.rolbypassrls)return false;if(role==='gate'){const g=await pool.query('SELECT enabled,draining FROM tracker_release_gate WHERE id=1');if(g.rowCount!==1||g.rows[0].enabled!==false)return false}return true}catch{return false}
 }));return results.every(Boolean);
}
function start(env=process.env){
 const config=renderConfig(env);const pools=Object.fromEntries(Object.entries(config.pools).map(([k,v])=>[k,new Pool(v)]));
 const monitor=operationalMonitor({emit:e=>process.stdout.write(JSON.stringify(e)+'\n')});for(const pool of Object.values(pools))pool.on('error',()=>{monitor.record('health',503,0);monitor.snapshot()});
 const adapter=renderAdapter({origin:config.origin,probe:()=>probePools(pools),monitor,maxActive:config.maxActive});
 const server=http.createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:16384},adapter.handle);server.keepAliveTimeout=5000;
 const timer=setInterval(()=>monitor.snapshot(),30000);timer.unref();server.listen(config.port,'0.0.0.0');
 let closing=false;async function stop(){if(closing)return;closing=true;clearInterval(timer);const closed=new Promise(r=>server.close(r));await adapter.drain();await closed;await Promise.all(Object.values(pools).map(p=>p.end()))}
 process.once('SIGTERM',()=>{stop().catch(()=>{process.exitCode=1})});process.once('SIGINT',()=>{stop().catch(()=>{process.exitCode=1})});
 return {server,stop};
}
if(require.main===module){try{start()}catch{process.stderr.write('Invalid staging configuration\n');process.exitCode=1}}
module.exports={start,probePools};
