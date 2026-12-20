// Staging configuration only. No live OAuth or production mode in this version.
const {X509Certificate}=require('node:crypto');
const isInt=(v,min,max)=>typeof v==='string'&&/^\d+$/.test(v)&&Number.isSafeInteger(Number(v))&&Number(v)>=min&&Number(v)<=max;
function renderConfig(env){
 const bad=()=>{throw Error('Invalid staging configuration')};
 if(env.TRACKER_STAGE!=='staging'||env.TRACKER_MODE!=='dark'||env.TRACKER_LIVE_OAUTH!=='false'||env.TRACKER_INGRESS_APPROVED!=='false')bad();
 if(Object.keys(env).some(k=>/^(FUB_|TRACKER_(OAUTH_CLIENT|OAUTH_SECRET|SYSTEM_KEY|EMBED_SECRET|PRODUCTION_))/.test(k)&&env[k]))bad();
 let origin;try{origin=new URL(env.TRACKER_ORIGIN)}catch{bad()}
 if(origin.protocol!=='https:'||origin.origin!==env.TRACKER_ORIGIN||origin.port||origin.hostname.endsWith('.onrender.com')||!origin.hostname.startsWith('staging.'))bad();
 if(!isInt(env.PORT,1024,65535)||!isInt(env.TRACKER_MAX_ACTIVE,1,4)||!isInt(env.TRACKER_DB_CONNECTION_BUDGET,12,100)||env.TRACKER_DB_DIRECT!=='confirmed')bad();
 const n=Number(env.TRACKER_MAX_ACTIVE),maxima={gate:n+1,auth:2*n+1,runtime:n+1},total=Object.values(maxima).reduce((a,b)=>a+b,0);
 // Budget includes 2 overlapping instances plus 4 reserve connections for maintenance/operator.
 if(total*2+4>Number(env.TRACKER_DB_CONNECTION_BUDGET))bad();
 let ca;try{ca=new X509Certificate(env.TRACKER_DB_CA_PEM).toString()}catch{bad()}
 const pools={},users=[],passwords=[],hosts=[];
 for(const role of ['gate','auth','runtime']){
  let u;try{u=new URL(env['TRACKER_DB_'+role.toUpperCase()+'_URL'])}catch{bad()}
  if(!['postgres:','postgresql:'].includes(u.protocol)||u.pathname!=='/tracker_staging'||u.username!=='tracker_staging_'+role||!u.password||u.search||u.hash||!u.hostname||u.hostname.includes('pooler')||['localhost','127.0.0.1','[::1]'].includes(u.hostname))bad();
  let password;try{password=decodeURIComponent(u.password)}catch{bad()}
  if(password.length<20)bad(); users.push(u.username);passwords.push(password);hosts.push(u.hostname+':'+(u.port||'5432'));
  pools[role]={host:u.hostname,port:Number(u.port||5432),database:'tracker_staging',user:u.username,password,ssl:{rejectUnauthorized:true,ca},max:maxima[role],connectionTimeoutMillis:1500,statement_timeout:10000,idleTimeoutMillis:30000};
 }
 if(new Set(users).size!==3||new Set(passwords).size!==3||new Set(hosts).size!==1)bad();
 return {origin:origin.origin,port:Number(env.PORT),maxActive:n,pools,mode:'dark'};
}
module.exports={renderConfig};
