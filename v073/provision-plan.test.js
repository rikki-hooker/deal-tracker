'use strict';
const t=require('node:test'),a=require('node:assert/strict');
const P=require('./provision-plan');
const {ROLE_LIMITS,MIN_BUDGET}=require('./preview');
const {options}=require('../v072/neon-runtime');
t('exact fictional field mapping and role limits',()=>{
 a.deepEqual(ROLE_LIMITS,{gate:6,auth:10,runtime:6});a.equal(MIN_BUDGET,30);
 const f=P.fixture();a.equal(Object.keys(f).length,64);
 a.equal(f.f01,'101 Example Street — TEST');a.equal(f.f02,'Deal Tracker TEST');a.equal(f.purchase_price,500000);a.equal(f.f05,null);
 a.equal(Object.values(f).filter(v=>v===false).length,48);a.equal(Object.values(f).filter(v=>v==='TBD').length,6);
});
t('minimal change set and independent credentials',()=>{
 const p=P.generatePasswords(),q=P.changes(p),env=P.credentials(p);
 a.equal(q.length,9);
 for(const k of Object.keys(p)){a.equal(options(env[P.NAMES[k]],k).password,p[k]);a.ok(q.every(x=>!x.text.includes(p[k])))}
 for(let i=0;i<3;i++){a.match(q[i].text,/LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT (6|10) PASSWORD 'SCRAM-SHA-256\$4096:/);a.ok(!q[i].values)}
 a.deepEqual(q[7].values.slice(0,2),[1578419160,115]);a.deepEqual(q[8].values,[1578419160,115,2,911]);
 for(const x of q)a.doesNotMatch(x.text,/\b(?:DROP|ALTER|UPDATE|DELETE|COMMIT|TRUNCATE|SET ROLE)\b/i);
 a.throws(()=>P.changes({gate:p.gate,auth:p.gate,runtime:p.runtime}));
});
t('drift and insufficient connection budget fail closed',()=>{
 a.throws(()=>P.verifyBaseline({gate:[{enabled:false,draining:true}]}));
 P.checkBudget({max:112,super_reserved:4,reserved:0});
 a.throws(()=>P.checkBudget({max:29,super_reserved:4,reserved:0}));
});
