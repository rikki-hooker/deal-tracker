// Dark staging only. No business routes; no OAuth, forwarding trust or external dispatch.
const http=require('node:http'),{Pool}=require('pg'),{renderConfig}=require('../v051/render-config'),{operationalMonitor}=require('../v051/monitor'),{probe}=require('./privileges');
function createDarkServer({origin,probeReady,monitor=operationalMonitor(),deadlineMs=2500,maxConnections=32}){
 const host=new URL(origin).host;let stopping=false,pending=null,waiters=0;const sockets=new Set();
 function respond(res,status){if(res.destroyed||res.headersSent)return;res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff','connection':'close'});res.end(JSON.stringify({ok:status===200}))}
 function readiness(){
  if(!pending){pending=Promise.resolve().then(probeReady).then(Boolean,()=>false).finally(()=>{pending=null})}
  let t;return Promise.race([pending,new Promise(r=>{t=setTimeout(()=>r(false),deadlineMs)})]).finally(()=>clearTimeout(t))
 }
 const server=http.createServer({requestTimeout:5000,headersTimeout:3000,maxHeaderSize:8192},async(req,res)=>{
  const start=Date.now();let status=503,kind='request',admitted=false;
  try{
   if(stopping)return;
   const count=req.rawHeaders.filter((h,i)=>i%2===0&&h.toLowerCase()==='host').length;
   if(count!==1||req.headers.host!==host){status=403;return}
   if(req.method!=='GET'||req.url!=='/healthz')return;
   kind='health';
   if(req.headers['transfer-encoding']||Number(req.headers['content-length']||0)!==0){status=400;return}
   if(waiters>=4)return;
   admitted=true;waiters++;
   status=(await readiness())&&!stopping?200:503;
  }catch{}finally{if(admitted)waiters--;respond(res,status);monitor.record(kind,status,Date.now()-start);monitor.snapshot()}
 });
 server.maxConnections=maxConnections;server.keepAliveTimeout=1000;
 server.on('connection',s=>{sockets.add(s);s.once('close',()=>sockets.delete(s));s.setTimeout(6000,()=>s.destroy())});
 let shutdown;
 function stop({graceMs=7000}={}){
  if(shutdown)return shutdown;stopping=true;
  shutdown=new Promise(resolve=>{let forced=false;const timer=setTimeout(()=>{forced=true;for(const s of sockets)s.destroy()},graceMs);server.close(()=>{clearTimeout(timer);monitor.record('shutdown',forced?503:200,0);monitor.snapshot();resolve({forced})});server.closeIdleConnections?.()});
  return shutdown
 }
 return {server,stop};
}
function start(env=process.env){
 const config=renderConfig(env),pools=Object.fromEntries(Object.entries(config.pools).map(([k,v])=>[k,new Pool({...v,query_timeout:2000})]));
 const monitor=operationalMonitor({emit:e=>process.stdout.write(JSON.stringify(e)+'\n')});
 for(const pool of Object.values(pools))pool.on('error',()=>{monitor.record('health',503,0);monitor.snapshot()});
 const app=createDarkServer({origin:config.origin,probeReady:()=>probe(pools),monitor});app.server.listen(config.port,'0.0.0.0');
 let closing;const stop=()=>closing??=(async()=>{const result=await app.stop();await Promise.all(Object.values(pools).map(p=>p.end()));return result})();
 for(const sig of ['SIGTERM','SIGINT'])process.once(sig,()=>{const watchdog=setTimeout(()=>process.exit(1),15000);stop().then(r=>{clearTimeout(watchdog);if(r.forced)process.exitCode=1},()=>{clearTimeout(watchdog);process.exitCode=1})});
 return {...app,stop};
}
if(require.main===module){try{start()}catch{process.stderr.write('Invalid staging configuration\n');process.exitCode=1}}
module.exports={createDarkServer,start};
