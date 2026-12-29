'use strict';
// Read-only compatibility check for the one approved fictional Neon compute.
// No application routes, migrations, FUB calls or permanent database changes.
const {randomBytes}=require('node:crypto');
const {checkServerIdentity}=require('node:tls');
const endpoint='ep-polished-forest-bmt7a13f';
function connectionOptions(raw){
 let u;try{u=new URL(raw.trim())}catch{throw Error('Invalid connection format')}
 const host=u.hostname;
 if(!['postgres:','postgresql:'].includes(u.protocol)||u.pathname!=='/neondb'||
    u.username!=='neondb_owner'||!u.password||u.hash||
    (u.port&&u.port!=='5432')||host.split('.')[0]!==endpoint||
    !host.endsWith('.neon.tech')||host.includes('-pooler'))throw Error('Wrong test endpoint, database or role');
 const seen=new Set();
 for(const [k,v] of u.searchParams){
  if(seen.has(k)||!(k==='sslmode'&&['require','verify-full'].includes(v)||k==='channel_binding'&&v==='require'))throw Error('Unsupported connection option');
  seen.add(k);
 }
 return {host,port:5432,database:'neondb',user:'neondb_owner',password:decodeURIComponent(u.password),
  ssl:{rejectUnauthorized:true,minVersion:'TLSv1.2',servername:host,checkServerIdentity:(_,cert)=>checkServerIdentity(host,cert)},
  enableChannelBinding:true,connectionTimeoutMillis:12000,query_timeout:12000,statement_timeout:10000,application_name:'tracker-fictional-preflight'};
}
const identitySQL=`SELECT current_database() AS db,current_user AS login,session_user AS session,
 current_setting('server_version_num')::int AS version_num,
 current_setting('server_version') AS version,
 current_setting('max_connections')::int AS max_connections,
 current_setting('superuser_reserved_connections')::int AS reserved,
 current_setting('reserved_connections')::int AS privileged_reserved,
 pg_backend_pid() AS pid,
 (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls,
 (SELECT version FROM pg_stat_ssl WHERE pid=pg_backend_pid()) AS tls_version,
 r.rolsuper,r.rolcreaterole,r.rolcreatedb,r.rolbypassrls,
 pg_has_role(current_user,'neon_superuser','MEMBER') AS neon_superuser,
 has_schema_privilege(current_user,'public','CREATE') AS public_create
 FROM pg_roles r WHERE r.rolname=current_user`;
function checkIdentity(x){
 if(!x||x.db!=='neondb'||x.login!=='neondb_owner'||x.session!==x.login||
  x.version_num<180000||x.version_num>=190000||
  x.rolsuper!==false||
  !x.rolcreaterole||!x.public_create)throw Error('Unexpected server identity or privileges');
}
// Neon terminates TLS at its endpoint proxy. pg_stat_ssl is backend telemetry,
// not verification of the authenticated client-to-proxy TLS channel.
function checkClientTLS(client,host){
 const socket=client.connection?.stream;
 if(socket?.encrypted!==true||socket.authorized!==true||
    typeof socket.getProtocol!=='function'||typeof socket.getPeerCertificate!=='function')throw Error('Client TLS not verified');
 const protocol=socket.getProtocol(),cert=socket.getPeerCertificate();
 if(!['TLSv1.2','TLSv1.3'].includes(protocol)||!cert||!Object.keys(cert).length||checkServerIdentity(host,cert))throw Error('Client TLS identity invalid');
 return protocol;
}
async function probe(Client,config){
 const clients=[];let stage='connect',locked=false;const key=[randomBytes(4).readInt32BE(),randomBytes(4).readInt32BE()];
 let a,b;
 try{
  a=new Client(config);clients.push(a);a.on?.('error',()=>{});await a.connect();
  b=new Client(config);clients.push(b);b.on?.('error',()=>{});await b.connect();
  stage='client TLS';const tlsA=checkClientTLS(a,config.host),tlsB=checkClientTLS(b,config.host);
  for(const c of clients){await c.query('SET default_transaction_read_only = on');await c.query("SET lock_timeout = '2s'")}
  stage='identity';const x=(await a.query(identitySQL)).rows[0],y=(await b.query(identitySQL)).rows[0];
  checkIdentity(x);checkIdentity(y);if(x.pid===y.pid)throw Error('Sessions not independent');
  stage='inventory';
  const inventory=(await a.query(`SELECT
   (SELECT count(*)::int FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f')) AS public_relations,
   (SELECT count(*)::int FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public') AS public_functions,
   (SELECT count(*)::int FROM pg_roles WHERE left(rolname,8)='tracker_') AS tracker_roles,
   (SELECT count(*)::int FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname NOT IN ('public','information_schema')) AS other_schemas`)).rows[0];
  stage='session locks';
  locked=(await a.query('SELECT pg_try_advisory_lock($1,$2) AS ok',key)).rows[0].ok===true;
  if(!locked||(await b.query('SELECT pg_try_advisory_lock($1,$2) AS ok',key)).rows[0].ok!==false)throw Error('Lock isolation failed');
  if((await a.query('SELECT pg_backend_pid() AS pid')).rows[0].pid!==x.pid)throw Error('Backend changed');
  if((await a.query('SELECT pg_advisory_unlock($1,$2) AS ok',key)).rows[0].ok!==true)throw Error('Lock release failed');locked=false;
  if((await b.query('SELECT pg_try_advisory_lock($1,$2) AS ok',key)).rows[0].ok!==true)throw Error('Lock transfer failed');
  if((await b.query('SELECT pg_advisory_unlock($1,$2) AS ok',key)).rows[0].ok!==true)throw Error('Lock release failed');
  if((await b.query('SELECT pg_backend_pid() AS pid')).rows[0].pid!==y.pid)throw Error('Backend changed');
  return {postgres_version:x.version,client_tls:[tlsA,tlsB],server_certificate_verified:true,backend_tls_reported:[x.tls,y.tls],backend_tls_versions:[x.tls_version,y.tls_version],independent_session_locks:true,max_connections:x.max_connections,reserved_connections:x.reserved,privileged_reserved_connections:x.privileged_reserved,owner_can_create_role:x.rolcreaterole,owner_neon_superuser_membership:x.neon_superuser,...inventory};
 }catch{throw Error('Preflight failed at '+stage+'; no schema changes attempted')}
 finally{if(locked&&a)await a.query('SELECT pg_advisory_unlock($1,$2)',key).catch(()=>{});await Promise.allSettled(clients.map(c=>c.end()))}
}
async function main(){
 if(process.stdin.isTTY||process.argv.length!==2||Number(process.versions.node.split('.')[0])!==22)throw Error('Use documented private stdin command with Node 22');
 let raw='';for await(const chunk of process.stdin){raw+=chunk;if(raw.length>4096)throw Error('Unexpected input')}
 let opts;try{opts=connectionOptions(raw)}catch{throw Error('Connection input rejected')};raw='';
 const {Client}=require('pg');const result=await probe(Client,opts);
 console.log(JSON.stringify(result,null,2));
 if(result.public_relations!==0||result.public_functions!==0||result.tracker_roles!==0||result.other_schemas!==0){console.log('HOLD: review existing database inventory before migrations');process.exitCode=2;return}
 console.log('V0.7.1 Neon read-only preflight passed; schema initialization remains on hold.');
}
if(require.main===module)main().catch(e=>{console.error(e.message.startsWith('Preflight failed at ')?e.message:'Preflight stopped: invalid input or local prerequisite');process.exitCode=1});
module.exports={connectionOptions,identitySQL,checkIdentity,checkClientTLS,probe};
