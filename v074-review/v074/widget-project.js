'use strict';
// Held, read-only projection. Reuse the exact established dashboard calculations;
// no alternate completion or deadline rules and no network/database access.
const {fields}=require('../../demo-data.json');
const {valid}=require('../../v04/store');
const {progress,applicable}=require('../../engine');
const workflow=require('../../v068/workflow');
const {sanitize}=require('./widget-summary');
const sections=[...new Set(fields.map(f=>f.section))];
const sectionFields=sections.map(section=>fields.map(f=>({...f,kind:f.section===section?f.kind:'text'})));
function createProjector({timeZone,clock=Date.now}){
 if(typeof timeZone!=='string'||!timeZone||typeof clock!=='function')throw Error('Unavailable');
 const formatter=new Intl.DateTimeFormat('en-CA',{timeZone,calendar:'iso8601',numberingSystem:'latn',year:'numeric',month:'2-digit',day:'2-digit'});
 return record=>{
  if(!record||!Number.isSafeInteger(record.id)||record.id<=0||typeof record.archived!=='boolean'||!Array.isArray(record.values)||record.values.length!==fields.length||!record.values.every((v,i)=>valid(fields[i],v)))throw Error('Unavailable');
  const v=record.values, now=clock();
  if(!Number.isFinite(now))throw Error('Unavailable');
  const parts=Object.fromEntries(formatter.formatToParts(new Date(now)).map(p=>[p.type,p.value]));
  const today=workflow.dateDay(parts.year+'-'+parts.month+'-'+parts.day);
  if(today===null)throw Error('Unavailable');
  const p=progress(fields,v);
  const closing=workflow.dateDay(v[4]);
  const groups=sections.map((label,i)=>({label,...progress(sectionFields[i],v)})).filter(g=>g.total>0);
  return sanitize({id:record.id,property:v[0],status:v[2],side:v[3],price:v[5],closing:closing===null?null:workflow.iso(closing),progress:p.percent,
   deadlines:workflow.deadlines(fields,record,today,applicable),
   sections:groups});
 };
}
module.exports={createProjector};
