'use strict';
// Read-only held adapter for the exact existing v04/v042/v043 storage schema.
// The injected runtime pool must be restricted and separately verified.
// No production target, connection creation, write method or route is enabled.
const {fields}=require('../../demo-data.json'),{valid}=require('../../v04/store');
const positive=n=>Number.isSafeInteger(n)&&n>0;
const check=b=>{if(!b)throw Error('Unavailable')};
const exact=(a,b)=>a&&b&&['accountId','userId','personId','dealId','generation','policyDigest','issuedAt','expiresAt'].every(k=>a[k]===b[k]);
function createRecordLoader({pool,authenticate,permittedDeals,targetClass,clock=Date.now}){
 check(targetClass==='isolated-fictional-rehearsal'&&typeof pool?.connect==='function'&&typeof authenticate==='function'&&typeof permittedDeals==='function');
 async function readTx(expected,id,session,fn){
  check(expected&&positive(id)&&typeof session==='string');
  const c=await authenticate(session);
  check(exact(expected,c)&&c.kind==='passkey'&&[c.accountId,c.userId,c.personId,c.dealId,c.generation].every(positive)&&c.dealId===id&&c.expiresAt>clock());
  const ids=await permittedDeals(c);check(Array.isArray(ids)&&ids.length===1&&ids[0]===id);
  const db=await pool.connect();let discard=false;
  try{
   await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
   check((await db.query("SELECT current_setting('transaction_read_only') AS read_only")).rows[0]?.read_only==='on');
   await db.query("SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='2s'");
   await db.query("SELECT set_config('tracker.account',$1,true),set_config('tracker.user',$2,true),set_config('tracker.person',$3,true)",[String(c.accountId),String(c.userId),String(c.personId)]);
   const a=await db.query('SELECT can_edit FROM public.transaction_access WHERE account_id=$1 AND deal_id=$2 AND user_id=$3 AND person_id=$4',[c.accountId,id,c.userId,c.personId]);
   check(a.rows.length===1&&a.rows[0].can_edit===false);
   const result=await fn(db,c);
   await db.query('COMMIT');
   return result;
  }catch(e){try{await db.query('ROLLBACK')}catch{discard=true}throw Error('Unavailable')}
  finally{db.release(discard)}
 }
 return Object.freeze({
  loadRecord:(expected,id,session)=>readTx(expected,id,session,async(db,c)=>{
   const r=await db.query('SELECT revision,field_values FROM public.transaction_records WHERE account_id=$1 AND deal_id=$2',[c.accountId,id]);check(r.rows.length===1);
   const row=r.rows[0],values=row.field_values,revision=Number(row.revision);
   check(values&&Object.keys(values).length===64&&fields.every(f=>Object.hasOwn(values,f.id)&&valid(f,values[f.id]))&&Number.isSafeInteger(revision)&&revision>=0);
   // The existing relational schema has no archive column; closed status
   // is honored by the existing deadline engine. No archive write.
   return {id,accountId:c.accountId,personId:c.personId,revision,archived:false,values:fields.map(f=>values[f.id])};
  }),
  confirmRecordAccess:(expected,id,session)=>readTx(expected,id,session,async(db,c)=>{
   const r=await db.query('SELECT 1 FROM public.transaction_records WHERE account_id=$1 AND deal_id=$2',[c.accountId,id]);return r.rows.length===1;
  })
 });
}
module.exports={createRecordLoader};
