const assert=require('node:assert/strict'),test=require('node:test'),w=require('./workflow'),{fields}=require('../demo-data.json'),{applicable,progress}=require('../engine');
const today=w.dateDay('2026-12-23'),ix=id=>fields.findIndex(f=>f.id===id);
function fixture(id=630){const values=Array(64).fill(null);values[0]='TEST Fictional';values[1]='TEST Client';values[2]='Active';values[3]='Buyer';return {id,values,archived:false}}
function set(r,id,v){r.values[ix(id)]=v;return r}
function entry(r){return {record:r,progress:progress(fields,r.values),deadlines:w.deadlines(fields,r,today,applicable)}}
test('date-only validation and date arithmetic incl Excel and leap boundaries',()=>{
 assert.equal(w.dateDay('2026-12-23'),w.dateDay('12/23/26'));
 assert.equal(w.iso(w.dateDay(46000)),'2025-12-09');
 assert.equal(w.dateDay('2024-02-29')+1,w.dateDay('2024-03-01'));
 for(const v of [null,'','N/A','Waived','Not applicable','2025-02-29','2026-13-01','02/30/26','2026-12-23T12:00:00Z',60,46000.5,Infinity,{}])assert.equal(w.dateDay(v),null);
 assert.equal(w.localToday(new Date(2026,11,23,23,59)),today);
 assert.equal(w.iso(null),'');
});
test('five explicit deadlines with inclusive seven-day horizon and no blank/invalid dates',()=>{
 const r=fixture();set(r,'f05','2026-12-31');set(r,'f27','2026-12-22');set(r,'f35','2026-12-23');set(r,'f46','2026-12-30');set(r,'f53','2026-12-24');
 assert.deepEqual(entry(r).deadlines.map(d=>[d.id,d.days,d.state]),[['f27',-1,'overdue'],['f35',0,'today'],['f53',1,'upcoming'],['f46',7,'upcoming'],['f05',8,'later']]);
 assert.deepEqual(w.summarize([entry(r)]),{overdue:1,today:1,upcoming:2,later:1});
 set(r,'f27','2026-02-30');set(r,'f35',null);assert.equal(entry(r).deadlines.length,3);
});
test('completion, waiver, not applicable, closed and archived suppression',()=>{
 const r=fixture();for(const id of ['f05','f27','f35','f46','f53'])set(r,id,'2026-12-23');
 set(r,'f57','Completed');set(r,'f28',true);set(r,'f39','Waived');set(r,'f45','No');set(r,'f54','No');assert.deepEqual(entry(r).deadlines,[]);
 set(r,'f57','Not started');assert.equal(entry(r).deadlines.length,1);
 r.archived=true;assert.deepEqual(entry(r).deadlines,[]);r.archived=false;set(r,'f03','Closed');assert.deepEqual(entry(r).deadlines,[]);
});
test('urgency, date, address and completion sorting and filters stay deterministic',()=>{
 const a=fixture(630),b=fixture(631),c=fixture(632);set(a,'f05','2026-12-25');set(b,'f27','2026-12-21');set(c,'f28','Completed');
 const es=[entry(c),entry(a),entry(b)];assert.deepEqual(w.sortEntries(es,'urgency').map(e=>e.record.id),[631,630,632]);assert.deepEqual(w.sortEntries(es,'closing').map(e=>e.record.id),[630,631,632]);assert.deepEqual(w.sortEntries(es,'completion').map(e=>e.record.id),[630,631,632]);assert.equal(w.matches(entry(b),'overdue'),true);assert.equal(w.matches(entry(a),'overdue'),false);assert.equal(w.matches(entry(c),'none'),true);assert.equal(w.matches(entry(c),'upcoming'),false);assert.equal(w.matches(entry(c),''),true);
});
test('summary CSV is bounded to supplied rows, no secrets and formula neutralization',()=>{
 const a=fixture(),b=fixture(631);a.values[0]='=HYPERLINK("x")';a.values[1]='  +SUM(1,2)';b.values[0]='NOT INCLUDED';set(a,'f27','2026-12-23');
 const csv=w.reportCsv([entry(a)]);assert.ok(csv.includes('"\'=HYPERLINK(""x"")"'));assert.ok(csv.includes('"\'  +SUM(1,2)"'));assert.ok(csv.includes('"Due today"'));assert.ok(!csv.includes('NOT INCLUDED'));assert.equal(csv.split('\r\n').length,3);
 for(const v of ['-1+2','@x','\t=1','\rtext','\u200b=1','＋1'])assert.ok(w.csvCell(v).startsWith('"\''));
 assert.equal(w.csvCell(123),'"123"');assert.equal(w.csvCell('plain,quote"'),'"plain,quote"""');
});
