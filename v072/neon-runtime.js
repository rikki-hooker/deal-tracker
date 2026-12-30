'use strict';
// No automatic connection, credential discovery or DDL. Caller supplies isolated
// role URLs privately after approval. Never use the migration owner at runtime.
const {checkServerIdentity}=require('node:tls');
const {TARGET}=require('../v071/neon-approval');
const {checkClientTLS}=require('../v071/preflight');
const ROLES=Object.freeze({gate:'tracker_staging_gate',auth:'tracker_staging_auth',runtime:'tracker_staging_runtime'});
const LIMITS=Object.freeze({gate:3,auth:5,runtime:3});
const unavailable=()=>Error('Runtime database unavailable');
function options(raw,role){
 try{
  if(!Object.hasOwn(ROLES,role)||typeof raw!=='string'||raw.length>4096||raw!==raw.trim())throw unavailable();
  const u=new URL(raw),seen=new Set();
  const password=decodeURIComponent(u.password);
  if(!['postgres:','postgresql:'].includes(u.protocol)||u.hostname!==TARGET.host||u.pathname!=='/'+TARGET.database||
   u.username!==ROLES[role]||!password||/^\*+$/.test(password)||password.length>1024||/[\r\n\0]/.test(password)||u.hash||(u.port&&u.port!=='5432'))throw unavailable();
  for(const [k,v] of u.searchParams){
   if(seen.has(k)||!(k==='sslmode'&&['require','verify-full'].includes(v)||k==='channel_binding'&&v==='require'))throw unavailable();
   seen.add(k);
  }
  return {host:TARGET.host,port:5432,database:TARGET.database,user:ROLES[role],password,
   ssl:{rejectUnauthorized:true,minVersion:'TLSv1.2',servername:TARGET.host,checkServerIdentity:(_,cert)=>checkServerIdentity(TARGET.host,cert)},
   enableChannelBinding:true,max:LIMITS[role],connectionTimeoutMillis:1500,statement_timeout:10000,
   query_timeout:12000,idle_in_transaction_session_timeout:45000,idleTimeoutMillis:1000,maxUses:1,allowExitOnIdle:true,
   application_name:'tracker-hosted-'+role,options:'-c search_path=pg_catalog,public'};
 }catch{throw unavailable()}
}
const identitySQL=`SELECT current_database() AS db,current_user AS login,session_user AS session,
 current_setting('server_version_num')::int AS version_num,
 r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication,r.rolinherit,r.rolcanlogin,r.rolconnlimit,
 has_schema_privilege(current_user,'public','CREATE') AS schema_create,
 has_schema_privilege(current_user,'public','USAGE') AS schema_usage,
 pg_has_role(current_user,'neon_superuser','MEMBER') AS neon_superuser
 FROM pg_roles r WHERE r.rolname=current_user`;
// Only call after options() has pinned the authorized direct Neon endpoint and role.
// Neon documents 60-bit entropy for Console/API/CLI-generated role passwords.
// Permit the observed provider-generated format, not arbitrary short passwords.
function approvedPasswordFormat(password){return typeof password==='string'&&(password.length>=20||/^npg_[A-Za-z0-9]{12}$/.test(password))}
function checkIdentity(x,role,connectionLimit){
 if(!x||x.db!==TARGET.database||x.login!==ROLES[role]||x.session!==x.login||
  !Number.isSafeInteger(x.version_num)||x.version_num<180000||x.version_num>=190000||
  x.rolsuper!==false||x.rolbypassrls!==false||x.rolcreaterole!==false||x.rolcreatedb!==false||
  x.rolreplication!==false||x.rolinherit!==true||x.rolcanlogin!==true||
  x.schema_create!==false||x.schema_usage!==true||x.neon_superuser!==false||
  (connectionLimit!==undefined&&x.rolconnlimit!==connectionLimit))throw unavailable();
}
async function checkedConnect(pool,role,connectionLimit,onHold){
 let c,stage='CONNECT';try{
  c=await pool.connect();stage='TLS';checkClientTLS(c,TARGET.host);
  stage='IDENTITY';const x=(await c.query(identitySQL)).rows[0];checkIdentity(x,role,connectionLimit);
  return c;
 }catch{try{onHold?.(role,stage)}catch{}if(c)c.release(true);throw unavailable()}
}
function createPools(urls,Pool,connectionLimits,onHold){
 if(typeof Pool!=='function'||!urls||Object.keys(urls).sort().join(',')!=='auth,gate,runtime')throw unavailable();
 if(connectionLimits!==undefined&&(!connectionLimits||Object.keys(connectionLimits).sort().join(',')!=='auth,gate,runtime'||Object.keys(ROLES).some(r=>!Number.isSafeInteger(connectionLimits[r])||connectionLimits[r]<LIMITS[r]||connectionLimits[r]>2*LIMITS[r])))throw unavailable();
 const configs=Object.fromEntries(Object.keys(ROLES).map(r=>[r,options(urls[r],r)]));
 if(new Set(Object.values(configs).map(c=>c.password)).size!==3)throw unavailable();
 const raw={};try{
  for(const role of Object.keys(ROLES)){raw[role]=new Pool(configs[role]);raw[role].on('error',()=>{});}
 }catch{for(const p of Object.values(raw))void p.end().catch(()=>{});throw unavailable()}
 const pools=Object.fromEntries(Object.entries(raw).map(([role,pool])=>[role,Object.freeze({
  options:Object.freeze({max:LIMITS[role],connectionTimeoutMillis:1500}),
  connect:()=>checkedConnect(pool,role,connectionLimits?.[role],onHold),
  async query(...args){const c=await checkedConnect(pool,role,connectionLimits?.[role],onHold);let discard=false;try{return await c.query(...args)}catch{discard=true;throw unavailable()}finally{c.release(discard)}}
 })]));
 return {pools,close:()=>Promise.allSettled(Object.values(raw).map(p=>p.end()))};
}
module.exports={ROLES,LIMITS,options,approvedPasswordFormat,identitySQL,checkIdentity,checkedConnect,createPools};
