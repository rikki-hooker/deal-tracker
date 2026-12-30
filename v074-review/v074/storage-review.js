'use strict';
// Pure prospective plan matching v043/storage.js. Does not connect or write.
// Existing records/ACL rows must come from independently verified snapshots.
// No access grant, database migration, or use of fictional TESTING is authorized by this module.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const positive=n=>Number.isSafeInteger(n)&&n>0;
function reviewStorage({source,fields,valid,accountId,userId,existingRecords,existingAccess,targetClass}){
 assert.equal(targetClass,'isolated-fictional-rehearsal'); // Real-data storage authorization is deliberately absent.
 assert.ok(positive(accountId)&&positive(userId)&&typeof valid==='function');
 assert.ok(source&&source.readyForReview===true&&source.readyForImport===false&&Array.isArray(source.records)&&Array.isArray(source.issues));
 assert.ok(Array.isArray(existingRecords)&&Array.isArray(existingAccess)&&fields.length===64);
 const records=[],access=[],conflicts=[],seen=new Set();
 for(const x of source.records){
  assert.ok(positive(x.dealId)&&positive(x.personId)&&!seen.has(x.dealId));seen.add(x.dealId);
  assert.equal(x.values.length,fields.length);assert.ok(x.values.every((v,i)=>valid(fields[i],v)));
  const field_values=Object.fromEntries(fields.map((f,i)=>[f.id,x.values[i]]));
  assert.equal(Object.keys(field_values).length,64);
  const existing=existingRecords.find(r=>r.account_id===accountId&&r.deal_id===x.dealId);
  if(existing){conflicts.push({dealId:x.dealId,code:'EXISTING_RECORD'});continue}
  if(existingAccess.some(r=>r.account_id===accountId&&r.deal_id===x.dealId)){conflicts.push({dealId:x.dealId,code:'EXISTING_ACCESS'});continue}
  records.push({account_id:accountId,deal_id:x.dealId,revision:0,field_values});
  access.push({account_id:accountId,deal_id:x.dealId,user_id:userId,person_id:x.personId,can_edit:false});
 }
 const digest=crypto.createHash('sha256').update(JSON.stringify({records,access,conflicts,sourceIssueCount:source.issues.length})).digest('hex');
 return {records,access,conflicts,digest,sourceIssueCount:source.issues.length,writeAuthorization:false};
}
module.exports={reviewStorage};
