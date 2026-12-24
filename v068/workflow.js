/* Pure fictional-dashboard helpers. No network, persistence or CRM access. */
const TrackerWorkflow = (() => {
  'use strict';
  const DAY = 86400000, UPCOMING_DAYS = 7;
  const finalTask = v => v === true || ['completed','waived','not applicable','n/a'].includes(String(v??'').trim().toLowerCase());
  const specs = [
    ['f05','f57','Closing'],
    ['f27','f28','Earnest money'],
    ['f35','f39','Inspections'],
    ['f46','f49','Appraisal'],
    ['f53','f55','Repairs']
  ];
  function day(y,m,d) {
    if(!Number.isInteger(y)||y<1900||y>2099||!Number.isInteger(m)||!Number.isInteger(d))return null;
    const t=Date.UTC(y,m-1,d), dt=new Date(t);
    return dt.getUTCFullYear()===y&&dt.getUTCMonth()===m-1&&dt.getUTCDate()===d?t/DAY:null;
  }
  function dateDay(v) {
    if(typeof v==='number'){
      if(!Number.isSafeInteger(v)||v<61||v>73050)return null;
      const dt=new Date(Date.UTC(1899,11,30)+v*DAY);
      return day(dt.getUTCFullYear(),dt.getUTCMonth()+1,dt.getUTCDate());
    }
    const s=String(v??'').trim();
    let m=s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
    if(m)return day(+m[1],+m[2],+m[3]);
    m=s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{2})$/);
    return m?day(2000+ +m[3],+m[1],+m[2]):null;
  }
  function localToday(now=new Date()) {return day(now.getFullYear(),now.getMonth()+1,now.getDate())}
  function iso(n){return Number.isSafeInteger(n)?new Date(n*DAY).toISOString().slice(0,10):''}
  function classify(days){return days<0?'overdue':days===0?'today':days<=UPCOMING_DAYS?'upcoming':'later'}
  function deadlines(fields,record,today,applicable) {
    if(!Number.isSafeInteger(today)||record.archived||!['Active','Pending'].includes(record.values[2]))return [];
    const v=record.values, index=id=>fields.findIndex(f=>f.id===id);
    return specs.flatMap(([dueId,taskId,label])=>{
      const i=index(dueId),j=index(taskId);
      if(i<0||j<0||fields[i].kind!=='date'||fields[j].kind!=='task'||!applicable(i,v)||!applicable(j,v)||finalTask(v[j]))return [];
      const d=dateDay(v[i]);if(d===null)return [];
      const days=d-today;return [{id:dueId,label,date:iso(d),days,state:classify(days)}];
    }).sort((a,b)=>a.days-b.days||a.id.localeCompare(b.id));
  }
  function summarize(entries){
    const counts={overdue:0,today:0,upcoming:0,later:0};
    for(const e of entries)for(const d of e.deadlines)counts[d.state]++;
    return counts;
  }
  function matches(entry,filter){return !filter||filter==='none'&&!entry.deadlines.length||entry.deadlines.some(d=>d.state===filter)}
  function sortEntries(entries,sort) {
    const dayKey=e=>e.deadlines[0]?.days??Infinity;
    const closeKey=e=>dateDay(e.record.values[4])??Infinity;
    const completion=e=>e.progress.percent??Infinity;
    return [...entries].sort((a,b)=>{
      let cmp=0;
      if(sort==='urgency')cmp=dayKey(a)-dayKey(b);
      else if(sort==='completion')cmp=completion(a)-completion(b);
      else if(sort==='closing')cmp=closeKey(a)-closeKey(b);
      else if(sort==='address')cmp=String(a.record.values[0]??'').localeCompare(String(b.record.values[0]??''));
      return cmp||a.record.id-b.record.id;
    });
  }
  function label(d){return d.state==='overdue'?Math.abs(d.days)+'d overdue':d.state==='today'?'Due today':'Due in '+d.days+'d'}
  function csvCell(value) {
    let v=value==null?'':String(value);
    // Neutralize spreadsheet formula prefixes (including disguised leading whitespace/control characters).
    if(typeof value!=='number'&&/^(?:[\s\u0000-\u001f\u007f\u200b\ufeff]*[=+\-@＝＋－＠]|[\t\r\n])/.test(v))v="'"+v;
    return '"'+v.replaceAll('"','""')+'"';
  }
  function reportCsv(entries) {
    const header=['Property','Client','Status','Representation','Purchase Price','Closing Date','Completed Tasks','Applicable Tasks','Completion Percent','Open Deadlines','Next Deadline','Next Deadline Date','Next Deadline Status','Archived'];
    const rows=entries.map(({record:r,progress:p,deadlines:ds})=>{
      const v=r.values,d=ds[0];return [v[0],v[1],v[2],v[3],typeof v[5]==='number'&&Number.isFinite(v[5])?v[5]:'',iso(dateDay(v[4])),p.done,p.total,p.percent,ds.length,d?.label,d?.date,d?label(d):'',r.archived?'Yes':'No'];
    });
    return [header,...rows].map(row=>row.map(csvCell).join(',')).join('\r\n')+'\r\n';
  }
  return Object.freeze({UPCOMING_DAYS,dateDay,localToday,iso,deadlines,summarize,matches,sortEntries,label,reportCsv,csvCell});
})();
if(typeof module!=='undefined')module.exports=TrackerWorkflow;
