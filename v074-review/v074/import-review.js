'use strict';
// Pure conversion only. No network, disk, database, or deployment hooks.
const assert = require('node:assert/strict');
const normalize = s => String(s ?? '').trim().toLowerCase().replace(/[^a-z0-9]/g,'');
const address = s => normalize(String(s).replace(/^\d{4}\s*-\s*/,''));
const positive = n => Number.isSafeInteger(n) && n > 0;
const rawCell = v => v === undefined || v === '' ? null : v;
const exactText = v => typeof v === 'string' && v.trim() && v.length <= 1024;
function date(v) {
 if(typeof v!=='string') return null;
 const m=v.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/); if(!m)return null;
 const y=+m[3], mo=+m[1], d=+m[2];
 if(y<1900||y>2099)return null;
 const t=new Date(Date.UTC(y,mo-1,d));return t.getUTCFullYear()===y&&t.getUTCMonth()===mo-1&&t.getUTCDate()===d?t.toISOString().slice(0,10):null;
}
function crosswalk(headers,fields) {
 assert.equal(headers.length,63);assert.equal(fields.length,64);
 assert.equal(new Set(fields.map(x=>x.id)).size,64);
 assert.equal(normalize(headers[5]),'progress');assert.equal(normalize(headers[34]),'inspectionreportsenttoamber');
 assert.equal(fields[5].id,'purchase_price');
 const used=new Set(), result=fields.map((f,i)=>{
  if(f.id==='purchase_price')return {id:f.id,kind:f.kind,source:'price'};
  if(['f59','postcard_mailed'].includes(f.id))return {id:f.id,kind:f.kind,source:'not-in-sheet'};
  // Duplicate Seller Disclosures Signed labels occur in two distinct checklist sections.
  // Pin each index AND label, accounting for the source-only inspection-report field.
  let j=i>=34&&i<=57?i+1:i;
  if(f.id==='f61'){j=60;assert.equal(normalize(headers[j]),'fubstageclosed');assert.equal(normalize(headers[61]),'fubaddressanniversaryanddealupdated')}
  if(f.id==='f63'){j=62;assert.ok(['clientfollowupreferralaskcompleted','clientfollowupreviewaskcompleted'].includes(normalize(headers[j])))}
  if(!['f61','f63'].includes(f.id))assert.equal(normalize(headers[j]),normalize(f.label));
  assert.ok(j>=0&&!used.has(j));used.add(j);return {id:f.id,kind:f.kind,source:j};
 });
 assert.deepEqual(headers.map((_,i)=>i).filter(i=>!used.has(i)),[5,34]);
 return result;
}
function convertCell(v,kind,issue) {
 v=rawCell(v);if(v===null)return null;
 const s=String(v).trim().toLowerCase(), marker={'waived':'Waived','n/a':'Not applicable','not applicable':'Not applicable'}[s];
 if(kind==='text'){assert.ok(exactText(v));return v}
 if(kind==='date'){const d=date(v);if(d)return d;if(marker)return marker;issue('NON_DATE_VALUE',v);return null}
 if(kind==='condition'){if(s==='true'||s==='yes')return 'Yes';if(s==='false'||s==='no')return 'No';if(s==='tbd')return 'TBD';if(marker)return marker;issue('UNKNOWN_CONDITION',v);return null}
 if(kind==='task'){if(s==='true'||s==='completed')return 'Completed';if(s==='false'||s==='not started')return 'Not started';if(s==='in progress')return 'In progress';if(marker)return marker;issue(date(v)?'DATE_IN_TASK':'AMBIGUOUS_TASK',v);return null}
 throw Error('Unsupported field kind');
}
// Bindings must be externally reviewed, not guessed. This function never authorizes deployment.
function rehearse({tab,headers,rows,fields,bindings,deals,corrections=[]}) {
 assert.ok(['Active Deals','Closed Deals'].includes(tab));assert.equal(rows.length,bindings.length);
 const mapping=crosswalk(headers,fields), ids=new Set(), issues=[];
 // A correction is a private reviewed input, never a change to the source workbook.
 // Optimistic comparison prevents applying an operator decision to a changed source cell.
 assert.ok(Array.isArray(corrections));
 const usedCorrections=new Set();
 for(const c of corrections){
  assert.ok(c&&Number.isSafeInteger(c.row)&&c.row>=4&&c.row<rows.length+4&&Number.isSafeInteger(c.column)&&c.column>=1&&c.column<=63);
  const m=mapping.find(x=>x.source===c.column-1);
  assert.ok(m&&['task','condition','date'].includes(m.kind)&&!['f05','f61'].includes(m.id));
  assert.ok(typeof c.reason==='string'&&c.reason.trim()&&c.reason.length<=500);
  assert.ok(Object.hasOwn(c,'expected')&&Object.hasOwn(c,'replacement'));
  const key=c.row+':'+c.column;assert.ok(!usedCorrections.has(key));usedCorrections.add(key);
  assert.deepEqual(rawCell(rows[c.row-4][c.column-1]),c.expected);
  convertCell(c.replacement,m.kind,()=>{throw Error('Unresolved correction')});
 }
 const result=rows.map((inputRow,i)=>{
  const row=[...inputRow];
  const applied=corrections.filter(c=>c.row===i+4);
  for(const c of applied)row[c.column-1]=c.replacement;

  assert.ok(Array.isArray(row)&&row.length<=63);const b=bindings[i];
  assert.ok(b&&b.row===i+4&&positive(b.dealId)&&positive(b.personId)&&!ids.has(b.dealId));
  const found=deals.filter(d=>d.id===b.dealId);assert.equal(found.length,1);const d=found[0];
  assert.equal(d.people.filter(p=>p.id===b.personId).length,1);
  const a=address(row[0]),z=address(d.name);assert.ok(a.length>=8&&z.length>=8&&(a.startsWith(z)||z.startsWith(a)));
  assert.ok(['Active','Pending','Closed'].includes(row[2])&&['Buyer','Seller'].includes(row[3]));
  assert.equal(tab==='Closed Deals',row[2]==='Closed');
  assert.ok(Number.isFinite(d.price)&&d.price>=0);
  ids.add(b.dealId);
  const issue=(field,code,raw)=>issues.push({row:b.row,field,code,raw});
  const values=mapping.map(m=>{
   if(m.source==='price')return d.price;
   if(m.source==='not-in-sheet')return null;
   if(m.id==='f61'){
    const stage=String(row[60]).toLowerCase(), addressUpdate=String(row[61]).toLowerCase();
    if(stage==='true'&&addressUpdate==='true')return 'Completed';
    if(stage==='false')return 'Not started';
    issue(m.id,'COMBINED_STATUS_UNPROVEN',rawCell(row[60]));return null;
   }
   return convertCell(row[m.source],m.kind,(code,raw)=>issue(m.id,code,raw));
  });
  assert.equal(values.length,64);
  assert.ok(typeof values[4]==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(values[4]));
  if(values[4]!==String(d.projectedCloseDate||'').slice(0,10)&&b.confirmedClosingDate!==values[4])issue('f05','CLOSING_DATE_CONFLICT',values[4]);
  const appraisal=values[fields.findIndex(f=>f.id==='f46')];
  if(tab==='Active Deals'&&typeof appraisal==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(appraisal)&&(appraisal>values[4]||appraisal.slice(0,4)<values[4].slice(0,4)&&Date.parse(values[4])-Date.parse(appraisal)>90*86400000))issue('f46','APPRAISAL_DATE_REVIEW',appraisal);
  return {dealId:b.dealId,personId:b.personId,values,sourceOnly:{progress:rawCell(row[5]),inspectionReportSentToAmber:rawCell(row[34]),fubStageClosed:rawCell(row[60]),fubAddressUpdated:rawCell(row[61]),followUp:rawCell(row[62]),confirmedCorrections:applied.map(c=>({column:c.column,expected:c.expected,replacement:c.replacement,reason:c.reason}))}};
 });
 return {records:result,issues,readyForReview:true,readyForImport:false};
}
module.exports={crosswalk,rehearse,date,convertCell};
