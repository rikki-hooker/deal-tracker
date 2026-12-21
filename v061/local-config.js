// Loopback-only, fictional dark readiness. Never expose this endpoint through a tunnel.
const {X509Certificate}=require('node:crypto'),{checkServerIdentity}=require('node:tls');
function localConfig(env){
 const bad=()=>{throw Error('Invalid local staging configuration')};
 if(env.TRACKER_STAGE!=='local-fictional'||env.TRACKER_MODE!=='dark'||env.TRACKER_LIVE_OAUTH!=='false'||env.TRACKER_INGRESS_APPROVED!=='false'||env.TRACKER_DB_DIRECT!=='confirmed')bad();
 if(Object.keys(env).some(k=>/^(PG[A-Z_]|DATABASE_URL$|FUB_|TRACKER_(OAUTH_|SYSTEM_KEY|EMBED_SECRET|PRODUCTION_|ORIGIN$))/.test(k)&&env[k]))bad();
 const int=(v,min,max)=>typeof v==='string'&&/^\d+$/.test(v)&&Number.isSafeInteger(+v)&&+v>=min&&+v<=max;
 if(!int(env.TRACKER_LOCAL_PORT,1024,65535)||!int(env.TRACKER_LOCAL_DB_PORT,1024,65535)||env.TRACKER_LOCAL_PORT===env.TRACKER_LOCAL_DB_PORT)bad();
 let ca;try{ca=new X509Certificate(env.TRACKER_DB_CA_PEM).toString()}catch{bad()}
 const pools={},passwords=[];
 for(const role of ['gate','auth','runtime']){
  let u,password;try{u=new URL(env['TRACKER_DB_'+role.toUpperCase()+'_URL']);password=decodeURIComponent(u.password)}catch{bad()}
  if(!['postgres:','postgresql:'].includes(u.protocol)||u.hostname!=='127.0.0.1'||u.port!==env.TRACKER_LOCAL_DB_PORT||u.pathname!=='/tracker_staging'||u.username!=='tracker_staging_'+role||u.search||u.hash||password.length<20)bad();
  passwords.push(password);pools[role]={host:'127.0.0.1',port:+env.TRACKER_LOCAL_DB_PORT,database:'tracker_staging',user:u.username,password,ssl:{rejectUnauthorized:true,ca,minVersion:'TLSv1.2',checkServerIdentity:(_,cert)=>checkServerIdentity('127.0.0.1',cert)},max:role==='auth'?3:2,connectionTimeoutMillis:1500,statement_timeout:5000,query_timeout:2000,idleTimeoutMillis:1000};
 }
 if(new Set(passwords).size!==3)bad();
 return {host:'127.0.0.1',port:+env.TRACKER_LOCAL_PORT,origin:'http://127.0.0.1:'+env.TRACKER_LOCAL_PORT,pools}
}
module.exports={localConfig};
