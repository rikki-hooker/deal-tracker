'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {connectionOptions,checkIdentity,probe}=require('./preflight');
const host='ep-polished-forest-bmt7a13f.us-east-1.aws.neon.tech';
const url='postgresql://neondb_owner:fictional%21@'+host+'/neondb?sslmode=require&channel_binding=require';
test('direct connection enforces explicit verified TLS and no URL in config',()=>{
 const c=connectionOptions(url);assert.equal(c.host,host);assert.equal(c.password,'fictional!');assert.equal(c.ssl.rejectUnauthorized,true);assert.equal(c.ssl.minVersion,'TLSv1.2');assert.equal(c.ssl.servername,host);assert.equal(c.enableChannelBinding,true);assert.equal(c.connectionString,undefined);
});
test('refuses arbitrary hosts, pooled endpoints, roles, database, insecure/duplicate parameters',()=>{
 for(const v of [url.replace(host,'evil.example'),url.replace('.neon.tech','.neon.tech.evil'),url.replace('bmt7a13f','bmt7a13f-pooler'),url.replace('neondb_owner','postgres'),url.replace('/neondb?','/other?'),url.replace('sslmode=require','sslmode=disable'),url+'&sslmode=verify-full',url+'&options=bad',url+'#secret',url.replace('/neondb?',':5433/neondb?')])assert.throws(()=>connectionOptions(v));
});
const identity={db:'neondb',login:'neondb_owner',session:'neondb_owner',version_num:180007,version:'18.7',max_connections:112,reserved:3,privileged_reserved:0,tls:true,tls_version:'TLSv1.3',rolsuper:false,rolcreaterole:true,public_create:true,neon_superuser:true};
test('identity check rejects version, TLS, session and privilege mismatches',()=>{
 checkIdentity(identity);
 for(const change of [{version_num:160000},{tls:false},{tls_version:'TLSv1.1'},{rolsuper:true},{rolcreaterole:false},{public_create:false},{session:'someone_else'}])assert.throws(()=>checkIdentity({...identity,...change}));
});
function fake({breakLock=false,inventory={public_relations:0,public_functions:0,tracker_roles:0,other_schemas:0}}={}){
 let pid=0,owner=null;const clients=[];
 class Client{
  constructor(){this.pid=++pid;clients.push(this)}
  async connect(){}
  async end(){this.closed=true;if(owner===this)owner=null}
  async query(q){
   if(q.startsWith('SET '))return {rows:[]};
   if(q.includes('current_database()'))return {rows:[{...identity,pid:this.pid}]};
   if(q.includes('public_relations'))return {rows:[inventory]};
   if(q.includes('pg_try_advisory_lock')){if(breakLock&&this.pid===2)return {rows:[{ok:true}]};const ok=owner===null;if(ok)owner=this;return {rows:[{ok}]}};
   if(q.includes('pg_advisory_unlock')){const ok=owner===this;if(ok)owner=null;return {rows:[{ok}]}};
   if(q.includes('pg_backend_pid'))return {rows:[{pid:this.pid}]};
   throw Error('unexpected query');
  }
 }
 return {Client,clients,lock:()=>owner};
}
test('successful lock exchange, inventory and cleanup',async()=>{
 const f=fake();const r=await probe(f.Client,connectionOptions(url));
 assert.equal(r.independent_session_locks,true);assert.equal(r.public_relations,0);assert.equal(f.lock(),null);assert(f.clients.every(c=>c.closed));
});
test('lock failure is sanitized and both connections close',async()=>{
 const f=fake({breakLock:true});await assert.rejects(probe(f.Client,connectionOptions(url)),{message:'Preflight failed at session locks; no schema changes attempted'});assert.equal(f.lock(),null);assert(f.clients.every(c=>c.closed));
});
