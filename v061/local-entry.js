// Local-only development. No application, OAuth, external address or tunnel support.
const {Pool}=require('pg'),{createDarkServer}=require('../v053/dark-entry'),{probe}=require('../v053/privileges'),{operationalMonitor}=require('../v051/monitor'),{localConfig}=require('./local-config');
async function startLocal(env=process.env,{emit=()=>{}}={}){
 const config=localConfig(env),pools=Object.fromEntries(Object.entries(config.pools).map(([k,v])=>[k,new Pool(v)]));const monitor=operationalMonitor({emit});
 for(const p of Object.values(pools))p.on('error',()=>{monitor.record('health',503,0);monitor.snapshot()});
 const app=createDarkServer({origin:config.origin,probeReady:()=>probe(pools),monitor,maxConnections:16});
 try{await new Promise((resolve,reject)=>{app.server.once('error',reject);app.server.listen(config.port,config.host,()=>{app.server.removeListener('error',reject);resolve()})})}
 catch{await Promise.all(Object.values(pools).map(p=>p.end()));throw Error('Local startup failed')}
 let closing;const stop=()=>closing??=(async()=>{const result=await app.stop();await Promise.all(Object.values(pools).map(p=>p.end()));return result})();
 return {server:app.server,stop};
}
if(require.main===module){startLocal(process.env,{emit:e=>process.stdout.write(JSON.stringify(e)+'\n')}).then(app=>{for(const sig of ['SIGINT','SIGTERM'])process.once(sig,()=>{const watchdog=setTimeout(()=>process.exit(1),15000);app.stop().then(r=>{clearTimeout(watchdog);if(r.forced)process.exitCode=1},()=>{clearTimeout(watchdog);process.exitCode=1})})},()=>{process.stderr.write('Local startup failed\n');process.exitCode=1})}
module.exports={startLocal};
