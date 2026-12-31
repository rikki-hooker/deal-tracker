'use strict';
const {test}=require('node:test'),a=require('node:assert/strict');
const {crosswalk,rehearse,date,convertCell}=require('../v074/import-review');
const {readWidget,acceptMessage,sanitize}=require('../v074/widget-summary');
// Test data is entirely fictional. No customer data, secrets or real IDs.
const fields=require('../fixtures/field-definitions.json');
const heads=fields.filter(f=>!['purchase_price','f59','postcard_mailed'].includes(f.id)).map(f=>f.id==='f61'?'FUB Stage Closed':f.id==='f63'?'Client Follow-Up + Referral Ask Completed':f.label);
heads.splice(5,0,'Progress');heads.splice(34,0,'Inspection report sent to amber');
const sample=heads.map((_,i)=>i<6?['123 Fiction Avenue, Fiction City','Example Client','Pending','Buyer','1/8/2027','49%'][i]:'FALSE');
for(const f of fields)if(f.kind==='date'){const i=heads.findIndex(h=>h===f.label);if(i>=6)sample[i]='1/3/2027'}
for(const f of fields)if(f.kind==='condition'){const i=heads.findIndex(h=>h===f.label);if(i>=0)sample[i]='No'}
const base={tab:'Active Deals',headers:heads,rows:[sample],fields,bindings:[{row:4,dealId:101,personId:202,confirmedClosingDate:'2027-01-08'}],deals:[{id:101,name:'2027 - 123 Fiction Avenue',price:510000,projectedCloseDate:'2027-01-06T00:00:00Z',people:[{id:202}]}]};
test('stable explicit label mapping has 64 targets; source-only fields retained',()=>{const v=rehearse(base);a.equal(v.records[0].values.length,64);a.equal(v.records[0].values[5],510000);a.equal(v.records[0].sourceOnly.progress,'49%');a.equal(v.readyForImport,false);a.ok(!v.issues.some(i=>i.code==='CLOSING_DATE_CONFLICT'))});
test('rejects changed or duplicate headers',()=>{const h=[...heads];h[5]='Purchase Price';a.throws(()=>crosswalk(h,fields));const h2=[...heads];h2[7]=h2[6];a.throws(()=>crosswalk(h2,fields))});
test('does not assign inspection-report cell to inspection deadline',()=>{const r=[...sample];r[34]='TRUE';r[35]='1/5/2027';const v=rehearse({...base,rows:[r]});a.equal(v.records[0].values[34],'2027-01-05');a.equal(v.records[0].sourceOnly.inspectionReportSentToAmber,'TRUE')});
test('rejects mismatched deal or person relationship',()=>{a.throws(()=>rehearse({...base,bindings:[{row:4,dealId:999,personId:202}]}));a.throws(()=>rehearse({...base,bindings:[{row:4,dealId:101,personId:999}]}))});
test('strict date normalization and ambiguous cells preserved for review',()=>{a.equal(date('2/29/2027'),null);a.equal(date('2/29/2028'),'2028-02-29');let issues=[];a.equal(convertCell('Yes','date',(c,v)=>issues.push([c,v])),null);a.equal(convertCell('1/12/2027','task',(c,v)=>issues.push([c,v])),null);a.deepEqual(issues,[['NON_DATE_VALUE','Yes'],['DATE_IN_TASK','1/12/2027']])});
test('source-only fields not invented; combined stage status needs proof',()=>{let r=[...sample];r[60]='TRUE';r[61]='FALSE';const v=rehearse({...base,rows:[r]});a.equal(v.records[0].values[60],null);a.equal(v.records[0].values[58],null);a.equal(v.records[0].values[63],null);a.ok(v.issues.some(x=>x.code==='COMBINED_STATUS_UNPROVEN'))});
test('unconfirmed closing date conflict stays flagged',()=>{const v=rehearse({...base,bindings:[{row:4,dealId:101,personId:202}]});a.ok(v.issues.some(x=>x.code==='CLOSING_DATE_CONFLICT'))});
const auth={accountId:11,userId:22,personId:33,kind:'passkey',generation:1,policyDigest:'a'.repeat(64),issuedAt:500,expiresAt:900000},signed={context:'person',account:{id:11},user:{id:22},person:{id:33}};
const summary={id:44,property:'123 Fiction Avenue',status:'Pending',side:'Buyer',price:510000,closing:'2027-01-08',progress:50,deadlines:[{label:'Closing',date:'2027-01-08',state:'later'}],sections:[{label:'Earnest money',done:2,total:2}],private:'must not leave server'};
const widget={session:'synthetic-session',context:{context:'example-signed',signature:'example-signature'},verifyContext:async()=>signed,authenticate:async()=>auth,permittedDeals:async()=>[44],loadRecord:async()=>({id:44,accountId:11,personId:33}),project:async()=>summary,confirmRecordAccess:async()=>true,clock:()=>1000};
test('authorized widget returns allowlisted summary only',async()=>{const out=await readWidget(widget);a.equal(out.expiresAt,61000);a.equal(out.records[0].property,summary.property);a.ok(!('private' in out.records[0]));a.ok(!('personId' in out.records[0]))});
test('signed context without authenticated session is rejected',async()=>{await a.rejects(()=>readWidget({...widget,session:''}));await a.rejects(()=>readWidget({...widget,authenticate:async()=>null}))});
test('different contact, account or user rejected before record load',async()=>{for(const k of ['accountId','userId','personId']){await a.rejects(()=>readWidget({...widget,authenticate:async()=>({...auth,[k]:999}),loadRecord:async()=>a.fail('must not read')}))}});
test('FUB sample or debug contexts fail closed',async()=>{for(const flag of ['example','debugState'])await a.rejects(()=>readWidget({...widget,verifyContext:async()=>({...signed,[flag]:false})}))});
test('cross-contact storage row and permission drift fail closed',async()=>{await a.rejects(()=>readWidget({...widget,loadRecord:async()=>({id:44,accountId:11,personId:999})}));let calls=0;await a.rejects(()=>readWidget({...widget,permittedDeals:async()=>++calls===1?[44]:[]}))});
test('session revoked during read fails closed',async()=>{let calls=0;await a.rejects(()=>readWidget({...widget,authenticate:async()=>++calls===1?auth:null}))});
test('malformed projection fails closed',()=>{a.throws(()=>sanitize({...summary,progress:101}));a.throws(()=>sanitize({...summary,price:-1}))});
test('popup messages require exact origin, exact window, nonce and unexpired lifetime',()=>{const ctx={origin:'https://fiction.example',popup:{},nonce:'a'.repeat(43),now:1000};const data={type:'tracker-widget-summary-v1',nonce:ctx.nonce,expiresAt:61000,records:[summary]};const ev={origin:ctx.origin,source:ctx.popup,data};a.equal(acceptMessage(ev,ctx).records.length,1);a.equal(acceptMessage({...ev,origin:'https://evil.example'},ctx),null);a.equal(acceptMessage({...ev,source:{}},ctx),null);a.equal(acceptMessage({...ev,data:{...data,nonce:'b'.repeat(43)}},ctx),null);a.equal(acceptMessage({...ev,data:{...data,expiresAt:999}},ctx),null);a.equal(acceptMessage({...ev,data:{...data,expiresAt:61001}},ctx),null)});
test('duplicate seller disclosure labels are independently mapped',()=>{let r=[...sample];r[11]='TRUE';r[29]='FALSE';const v=rehearse({...base,rows:[r]});a.equal(v.records[0].values[11],'Completed');a.equal(v.records[0].values[29],'Not started')});
const {controller,relay,render}=require('../v074/widget-client');
function mock(){
 const make=()=>({children:[],textContent:'',append(n){this.children.push(n)},replaceChildren(){this.children=[]},setAttribute(){}});const handlers={},doc={createElement:make,addEventListener:(n,f)=>handlers[n]=f,hidden:false};let timers=new Map(),seq=0;
 const win={location:{origin:'https://fiction.example'},addEventListener:(n,f)=>handlers[n]=f,removeEventListener:n=>delete handlers[n],setTimeout:f=>{timers.set(++seq,f);return seq},clearTimeout:k=>timers.delete(k)};
 return {win,doc,container:make(),status:make(),handlers,timers};
}
test('widget clears previous data, consumes nonce and expires without persistence',()=>{const m=mock(),popup={},nonce='a'.repeat(43),c=controller({...m,accept:acceptMessage,openPopup:()=>popup,makeNonce:()=>nonce,clock:()=>1000});a.equal(c.start(),true);const event={origin:m.win.location.origin,source:popup,data:{type:'tracker-widget-summary-v1',nonce,expiresAt:61000,records:[summary]}};m.handlers.message(event);a.equal(m.container.children.length,1);m.handlers.message(event);a.equal(m.container.children.length,1);m.timers.values().next().value();a.equal(m.container.children.length,0);a.equal(c.start(),true);m.handlers.pagehide();a.equal(m.container.children.length,0)});
test('popup blocked leaves no visible records or usable nonce',()=>{const m=mock(),c=controller({...m,accept:acceptMessage,openPopup:()=>null,makeNonce:()=>'a'.repeat(43)});a.equal(c.start(),false);a.equal(m.container.children.length,0)});
test('renderer treats strings as inert text',()=>{const m=mock();render(m.doc,m.container,[{...summary,property:'<script>bad</script>'}]);a.equal(m.container.children[0].children[0].textContent,'<script>bad</script>')});
test('relay targets only exact app origin and never sends credential token',()=>{let got;const win={opener:{postMessage:(p,o)=>got={p,o}},location:{origin:'https://fiction.example'}};a.equal(relay(win,'a'.repeat(43),{expiresAt:61000,records:[summary]}),true);a.equal(got.o,win.location.origin);a.ok(!('session'in got.p));a.equal(relay(win,'bad',{}),false)});
const {reviewStorage}=require('../v074/storage-review');
const valid=(f,v)=>v===null||(f.kind==='currency'?typeof v==='number'&&Number.isFinite(v)&&v>=0&&v<=1e10:f.kind==='task'?['Not started','In progress','Completed','Waived','Not applicable'].includes(v):f.kind==='condition'?['Yes','No','TBD','Waived','Not applicable'].includes(v):f.kind==='date'?['Waived','Not applicable','N/A'].includes(v)||/^\d{4}-\d{2}-\d{2}$/.test(v):typeof v==='string'&&v.length<=500);
const storage={source:rehearse(base),fields,valid,accountId:11,userId:22,existingRecords:[],existingAccess:[],targetClass:'isolated-fictional-rehearsal'};
test('prospective storage plan binds exact contact, uses 64 validated fields and grants no edit permission',()=>{const r=reviewStorage(storage);a.equal(r.records.length,1);a.equal(Object.keys(r.records[0].field_values).length,64);a.equal(r.access[0].person_id,202);a.equal(r.access[0].can_edit,false);a.equal(r.writeAuthorization,false);a.match(r.digest,/^[a-f0-9]{64}$/)});
test('preexisting record or ACL is a hold rather than update or grant',()=>{const r=reviewStorage({...storage,existingRecords:[{account_id:11,deal_id:101}]});a.equal(r.records.length,0);a.equal(r.access.length,0);a.equal(r.conflicts[0].code,'EXISTING_RECORD');const q=reviewStorage({...storage,existingAccess:[{account_id:11,deal_id:101,user_id:33}]});a.equal(q.conflicts[0].code,'EXISTING_ACCESS')});
test('production or unpinned target and invalid field values fail closed',()=>{a.throws(()=>reviewStorage({...storage,targetClass:'production'}));const copy=structuredClone(storage.source);copy.records[0].values[5]='not a price';a.throws(()=>reviewStorage({...storage,source:copy}))});
const {createWidgetEndpoint}=require('../v074/widget-endpoint');
const endpointConfig={...widget,origin:'https://fiction.example',limit:async()=>true,readSession:()=>widget.session};
const request=(overrides={})=>new Request('https://fiction.example/widget/summary',{method:'POST',headers:{'origin':'https://fiction.example','sec-fetch-site':'same-origin','content-type':'application/json','x-tracker-request':'1',...overrides},body:JSON.stringify({context:'synthetic',signature:'synthetic'})});
test('proposed summary endpoint only accepts authenticated same-origin POST and sends no-store',async()=>{const e=createWidgetEndpoint(endpointConfig),r=await e(request(),'a'.repeat(64));a.equal(r.status,200);a.equal(r.headers.get('cache-control'),'no-store');a.equal((await r.json()).records.length,1);for(const h of [{origin:'https://evil.example'},{'sec-fetch-site':'cross-site'},{authorization:'Bearer invented'},{'x-tracker-request':'0'}])a.equal((await e(request(h),'a'.repeat(64))).status,403)});
test('summary endpoint has no anonymous read or rate-limit bypass',async()=>{const key='a'.repeat(64);const e=createWidgetEndpoint({...endpointConfig,readSession:()=>null});a.equal((await e(request(),key)).status,401);a.equal((await createWidgetEndpoint({...endpointConfig,limit:async()=>false})(request(),key)).status,429);a.equal((await e(request(),'untrusted')).status,403)});
test('oversized request does not reach authorization/storage',async()=>{const e=createWidgetEndpoint({...endpointConfig,authenticate:async()=>a.fail('must not authenticate')});const r=new Request('https://fiction.example/widget/summary',{method:'POST',headers:{origin:'https://fiction.example','sec-fetch-site':'same-origin','content-type':'application/json','x-tracker-request':'1'},body:JSON.stringify({context:'a'.repeat(13000),signature:'synthetic'})});a.equal((await e(r,'a'.repeat(64))).status,413)});
test('confirmed source-cell corrections retain original values and do not mutate source',()=>{const r=[...sample];r[46]='3/17/2025';const correction={row:4,column:47,expected:'3/17/2025',replacement:'1/2/2027',reason:'operator confirmed'};const v=rehearse({...base,rows:[r],corrections:[correction]});a.equal(v.records[0].values[45],'2027-01-02');a.equal(r[46],'3/17/2025');a.equal(v.records[0].sourceOnly.confirmedCorrections[0].expected,'3/17/2025');a.ok(!v.issues.some(x=>x.code==='APPRAISAL_DATE_REVIEW'))});
test('stale, duplicate, untyped or identity-altering corrections fail closed',()=>{const c={row:4,column:47,expected:'1/3/2027',replacement:'1/2/2027',reason:'operator confirmed'};a.throws(()=>rehearse({...base,corrections:[{...c,expected:'different'}]}));a.throws(()=>rehearse({...base,corrections:[c,c]}));a.throws(()=>rehearse({...base,corrections:[{...c,column:1}]}));a.throws(()=>rehearse({...base,corrections:[{...c,replacement:'Yes'}]}))});
const {createProjector}=require('../v074/widget-project');
const engine=require('../../engine'), workflow=require('../../v068/workflow');
const productionFields=require('../../demo-data.json').fields;
const project=createProjector({timeZone:'America/Los_Angeles',clock:()=>Date.parse('2027-01-09T02:00:00Z')});
function projectedRecord(){
 const values=rehearse(base).records[0].values;
 return {id:44,archived:false,values};
}
test('widget projects exact existing dashboard field schema, progress and deadlines in configured calendar zone',()=>{
 a.deepEqual(fields,productionFields);
 const r=projectedRecord(),out=project(r);
 a.equal(out.progress,engine.progress(productionFields,r.values).percent);
 a.deepEqual(out.deadlines,workflow.deadlines(productionFields,r,workflow.dateDay('2027-01-08'),engine.applicable).map(({label,date,state})=>({label,date,state})));
 a.ok(out.deadlines.some(x=>x.label==='Closing'&&x.state==='today'));
 a.equal(out.sections.reduce((n,g)=>n+g.done,0),engine.progress(fields,r.values).done);
 a.equal(out.sections.reduce((n,g)=>n+g.total,0),engine.progress(fields,r.values).total);
 a.ok(!('values' in out));a.ok(!('client' in out));a.ok(!('personId' in out));
});
test('closed and archived transactions suppress open deadlines exactly as existing dashboard',()=>{
 const r=projectedRecord();a.deepEqual(project({...r,archived:true}).deadlines,[]);
 const v=[...r.values];v[2]='Closed';a.deepEqual(project({...r,values:v}).deadlines,[]);
});
test('no applicable checklist tasks remain unknown rather than misleading zero percent',()=>{
 const r=projectedRecord();const values=r.values.map((v,i)=>fields[i].kind==='task'?'Not applicable':v);
 const out=project({...r,values});a.equal(out.progress,null);a.deepEqual(out.sections,[]);
 const m=mock();render(m.doc,m.container,[out]);a.ok(m.container.children[0].children.some(x=>x.textContent==='No applicable checklist tasks'));a.ok(!m.container.children[0].children.some(x=>x.textContent==='0% complete'));
});
test('projector rejects incomplete/malformed stored fields and absent archive state',()=>{
 const r=projectedRecord();a.throws(()=>project({...r,archived:undefined}));a.throws(()=>project({...r,values:r.values.slice(1)}));
 const v=[...r.values];v[5]='invalid';a.throws(()=>project({...r,values:v}));a.throws(()=>createProjector({timeZone:'Not/AZone'}));
});
const {createPolicy,createMultiContactReview}=require('../v074/multi-contact-review');
const multiFixture={targetClass:'isolated-fictional-rehearsal',accountId:11,userId:22,issuedAt:1000,expiresAt:1000000,grants:[{personId:33,dealId:44,generation:1,canEdit:false},{personId:34,dealId:45,generation:2,canEdit:false}]};
const multiToken='X'.repeat(43);
const multiClaims=(personId=33,dealId=44,generation=1)=>({kind:'passkey',accountId:11,userId:22,personId,dealId,generation,issuedAt:2000,expiresAt:902000,policyDigest:createPolicy(multiFixture).digest});
const multiConfig={input:multiFixture,verifyContext:async()=>signed,lookupSession:async()=>multiClaims(),loadGrant:async c=>({...c,generation:c.personId===33?1:2,enabled:true,canEdit:false}),readMembership:async c=>({accountId:c.accountId,userId:c.userId,personId:c.personId,relationshipDealIds:[c.dealId,99],complete:true}),clock:()=>3000};
test('held multi-contact model has deterministic immutable explicit grants and no write authorization',()=>{
 const p=createPolicy(multiFixture),reversed=createPolicy({...multiFixture,grants:[...multiFixture.grants].reverse()});
 a.equal(p.digest,reversed.digest);a.ok(Object.isFrozen(p.grants[0]));a.equal(createMultiContactReview(multiConfig).writeAuthorization,false);
 for(const c of [{targetClass:'production'},{grants:[...multiFixture.grants,{...multiFixture.grants[0],dealId:61}]},{grants:[{...multiFixture.grants[0],canEdit:true}]}])a.throws(()=>createPolicy({...multiFixture,...c}));
});
test('signed approved launch provides only a challenge binding, never a session or authorization for other contacts',async()=>{
 const m=createMultiContactReview(multiConfig),x=await m.authorizeLaunch({context:'synthetic',signature:'synthetic'});
 a.equal(x.personId,33);a.equal(x.dealId,44);a.equal(x.readOnly,true);a.ok(!('session' in x));
 for(const bad of [{...signed,person:{id:99}},{...signed,user:{id:88}},{...signed,account:{id:88}},{...signed,example:false}])await a.rejects(()=>createMultiContactReview({...multiConfig,verifyContext:async()=>bad}).authorizeLaunch({}));
});
test('one user can receive distinct correctly bound contact sessions but never union deal access',async()=>{
 const m=createMultiContactReview(multiConfig),first=await m.authenticate(multiToken);a.deepEqual(await m.permittedDeals(first),[44]);
 const other=createMultiContactReview({...multiConfig,lookupSession:async()=>multiClaims(34,45,2)}),second=await other.authenticate(multiToken);a.deepEqual(await other.permittedDeals(second),[45]);
 a.equal(await createMultiContactReview({...multiConfig,lookupSession:async()=>multiClaims(34,44,2)}).authenticate(multiToken),null);
 await a.rejects(()=>m.permittedDeals({...first,personId:34}));
});
test('expired or overlong sessions, wrong policy, passkey method or generation fail closed',async()=>{
 const good=multiClaims();
 for(const bad of [{...good,expiresAt:2999},{...good,expiresAt:902001},{...good,policyDigest:'f'.repeat(64)},{...good,generation:2},{...good,kind:'password'},{...good,issuedAt:3001}])a.equal(await createMultiContactReview({...multiConfig,lookupSession:async()=>bad}).authenticate(multiToken),null);
 a.equal(await createMultiContactReview({...multiConfig,clock:()=>1000000}).authenticate(multiToken),null);
});
test('revoked or changed live ACL, incomplete relationship or provider identity fail closed',async()=>{
 for(const mutate of [c=>({...c,generation:2,enabled:true,canEdit:false}),c=>({...c,generation:1,enabled:false,canEdit:false}),c=>({...c,generation:1,enabled:true,canEdit:true})])a.equal(await createMultiContactReview({...multiConfig,loadGrant:async c=>mutate(c)}).authenticate(multiToken),null);
 for(const mutate of [p=>({...p,complete:false}),p=>({...p,relationshipDealIds:[99]}),p=>({...p,userId:55})])a.equal(await createMultiContactReview({...multiConfig,readMembership:async c=>mutate(await multiConfig.readMembership(c))}).authenticate(multiToken),null);
});
test('revocation during membership recheck cannot issue or return a session',async()=>{
 let lookups=0;
 const m=createMultiContactReview({...multiConfig,lookupSession:async()=>++lookups===1?multiClaims():null});a.equal(await m.authenticate(multiToken),null);
 let active=true;const f=createMultiContactReview({...multiConfig,loadGrant:async c=>({...c,generation:1,enabled:active,canEdit:false})});const s=await f.authenticate(multiToken);active=false;await a.rejects(()=>f.permittedDeals(s));
});
test('held widget refuses different signed contact even if both belong to reviewed account',async()=>{
 const m=createMultiContactReview(multiConfig);
 await a.rejects(()=>readWidget({...widget,session:multiToken,authenticate:m.authenticate,permittedDeals:m.permittedDeals,verifyContext:async()=>({...signed,person:{id:34}})}));
});
test('summary lifetime never outlasts remaining authenticated session',async()=>{
 const expiring={...auth,expiresAt:1500};
 const out=await readWidget({...widget,authenticate:async()=>expiring});a.equal(out.expiresAt,1500);
 await a.rejects(()=>readWidget({...widget,authenticate:async()=>({...auth,expiresAt:1000})}));
});
test('session policy or grant generation changing mid-read fails closed',async()=>{
 for(const change of [{generation:2},{policyDigest:'b'.repeat(64)},{issuedAt:700}]){
  let calls=0;await a.rejects(()=>readWidget({...widget,authenticate:async()=>++calls===1?auth:{...auth,...change}}));
 }
});
test('valid multi-contact authorization connects to held widget only for one exact contact and deal',async()=>{
 const m=createMultiContactReview(multiConfig);
 const out=await readWidget({...widget,session:multiToken,authenticate:m.authenticate,permittedDeals:m.permittedDeals,clock:()=>3000});
 a.deepEqual(out.records.map(x=>x.id),[44]);a.equal(out.expiresAt,63000);
});
test('widget fails closed when storage ACL is revoked before response or recheck is absent',async()=>{
 await a.rejects(()=>readWidget({...widget,confirmRecordAccess:async()=>false}));
 await a.rejects(()=>readWidget({...widget,confirmRecordAccess:undefined}));
});
const {createProviderReview}=require('../v074/provider-review');
const {createGuardedWidgetReview}=require('../v074/guarded-widget-review');
const {createHmac}=require('node:crypto');
const syntheticSecret='fictional-signing-fixture';
const signedLaunch=(c=signed)=>{const context=Buffer.from(JSON.stringify(c)).toString('base64url');return {context,signature:createHmac('sha256',syntheticSecret).update(context).digest('hex')}};
const providerClaims={accountId:11,userId:22,personId:33,dealId:44};
function providerFixture(overrides={}){
 const calls=[];
 const send=async(url,opts)=>{
  calls.push(url);a.equal(opts.method,'GET');a.equal(opts.redirect,'error');a.equal(opts.headers.Authorization,'Basic '+Buffer.from('fictional-key:').toString('base64'));a.equal(opts.headers['X-System'],'fictional-system');a.equal(opts.headers['X-System-Key'],'fictional-system-key');a.ok(opts.signal instanceof AbortSignal);
  const u=new URL(url);a.equal(u.origin,'https://api.followupboss.com');
  if(u.pathname==='/v1/identity')return Response.json(overrides.identity||{account:{id:11},user:{id:22}});
  const n=Number(u.pathname.split('/').at(-1));
  if(u.pathname.startsWith('/v1/people/'))return Response.json(overrides.person||{id:n});
  a.equal(u.pathname,'/v1/deals');a.equal(u.searchParams.get('limit'),'100');a.equal(u.searchParams.get('includeArchived'),'1');
  const id=u.searchParams.get('personId')==='33'?44:45;
  if(overrides.response)return overrides.response();
  return Response.json(overrides.deals||{_metadata:{collection:'deals',offset:0,total:1,next:null,nextLink:null},deals:[{id,status:'Archived'}]});
 };
 return {calls,...createProviderReview({input:multiFixture,key:'fictional-key',system:'fictional-system',systemKey:'fictional-system-key',secret:syntheticSecret,send,clock:()=>3000})};
}
test('pinned FUB verifier accepts only signed reviewed person context and excludes sample/debug',()=>{
 const p=providerFixture(),x=signedLaunch();a.deepEqual(p.verifyContext(x),signed);
 a.equal(p.verifyContext({...x,signature:'0'.repeat(64)}),null);
 for(const c of [{...signed,example:false},{...signed,debugState:'working'},{...signed,person:{id:99}},{...signed,user:{id:99}},{...signed,account:{id:99}}])a.equal(p.verifyContext(signedLaunch(c)),null);
 a.equal(p.calls.length,0);
});
test('provider transport permits only reviewed account/user/person/deal GETs and includes archived relationships',async()=>{
 const p=providerFixture();a.deepEqual(await p.readMembership(providerClaims),{accountId:11,userId:22,personId:33,relationshipDealIds:[44],complete:true});
 a.equal(p.calls.length,3);a.equal(p.calls[2],'https://api.followupboss.com/v1/deals?personId=33&limit=100&includeArchived=1');
 for(const c of [{...providerClaims,accountId:99},{...providerClaims,userId:99},{...providerClaims,personId:99},{...providerClaims,dealId:45}])a.equal(await p.readMembership(c),null);
 a.equal(p.calls.length,3);a.deepEqual((await p.readMembership({...providerClaims,personId:34,dealId:45})).relationshipDealIds,[45]);
});
test('provider denies incomplete, duplicate, mismatched, deleted or malformed relationship responses',async()=>{
 const m={collection:'deals',offset:0,total:1,next:null,nextLink:null};
 for(const deals of [{deals:[{id:44}]},{_metadata:{...m,total:2},deals:[{id:44}]},{_metadata:{...m,next:'cursor'},deals:[{id:44}]},{_metadata:{...m,nextLink:'https://evil.example'},deals:[{id:44}]},{_metadata:{...m,total:2},deals:[{id:44},{id:44}]},{_metadata:m,deals:[{id:45}]},{_metadata:m,deals:[{id:44,status:'Deleted'}]},{_metadata:{...m,offset:1},deals:[{id:44}]}])a.equal(await providerFixture({deals}).readMembership(providerClaims),null);
 a.equal(await providerFixture({identity:{account:{id:11},user:{id:99}}}).readMembership(providerClaims),null);
 a.equal(await providerFixture({person:{id:34}}).readMembership(providerClaims),null);
 for(const response of [()=>new Response('bad',{status:429}),()=>new Response('bad',{status:200}),()=>new Response('x',{headers:{'content-length':'1048577'}})])a.equal(await providerFixture({response}).readMembership(providerClaims),null);
});
function gateFixture({enabled=true,draining=false,slots=true,lock=true}={}){
 const events=[];let discarded=null;
 const pool={connect:async()=>({query:async(sql,args)=>{events.push(sql);if(sql.includes('pg_try_advisory_lock_shared'))return {rows:[{ok:lock}]};if(sql.includes('SELECT enabled,draining'))return {rows:[{enabled,draining}]};if(sql.includes('pg_try_advisory_lock('))return {rows:[{ok:slots}]};if(sql.includes('pg_advisory_unlock'))return {rows:[{ok:true}]};throw Error('Unexpected fixture query')},release:bad=>{discarded=bad;events.push('release')}})};
 return {pool,events,get discarded(){return discarded}};
}
const reviewOrigin='https://fixture.example';
function guardedFixture(gate,overrides={}){
 const p=providerFixture(),m=createMultiContactReview({...multiConfig,...p});let loads=0;
 const endpointDependencies={...widget,verifyContext:p.verifyContext,authenticate:m.authenticate,permittedDeals:m.permittedDeals,loadRecord:async(...args)=>{loads++;return widget.loadRecord(...args)},limit:async()=>true,readSession:()=>multiToken,...overrides};
 const config={input:multiFixture,origin:reviewOrigin,frameOrigin:'https://fub.example',rateKey:Buffer.alloc(32,7),pool:gate.pool,endpointDependencies,clock:()=>3000};
 return {dispatch:createGuardedWidgetReview(config),config,provider:p,get loads(){return loads}};
}
function guardedRequest(launch=signedLaunch(),headers={},path='/widget/summary',method='POST'){
 return new Request(reviewOrigin+path,{method,headers:{origin:reviewOrigin,host:'fixture.example','x-forwarded-host':'fixture.example','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.1','sec-fetch-site':'same-origin','content-type':'application/json','x-tracker-request':'1',...headers},body:method==='POST'?JSON.stringify(launch):undefined});
}
test('actual existing candidate and global admission guard dispatch only the authorized signed summary',async()=>{
 const g=gateFixture(),v=guardedFixture(g);const r=await v.dispatch(guardedRequest());a.equal(r.status,200);a.equal(r.headers.get('cache-control'),'no-store');a.deepEqual((await r.json()).records.map(x=>x.id),[44]);a.equal(v.loads,1);
 a.ok(g.events.some(x=>x.includes('pg_try_advisory_lock_shared')));a.ok(g.events.some(x=>x.includes('pg_advisory_unlock_shared')));a.equal(g.events.at(-1),'release');a.equal(g.discarded,false);
 const wrong=await v.dispatch(guardedRequest(signedLaunch({...signed,person:{id:34}})));a.equal(wrong.status,403);a.equal(v.loads,1);
});
test('closed/draining gate, unavailable shared lock or global slots prevent provider and storage access',async()=>{
 for(const options of [{enabled:false,draining:true},{enabled:true,draining:true},{lock:false},{slots:false}]){
  const g=gateFixture(options),v=guardedFixture(g);const r=await v.dispatch(guardedRequest());a.equal(r.status,503);a.equal(v.loads,0);a.equal(v.provider.calls.length,0);a.equal(g.events.at(-1),'release');
 }
});
test('guarded composition denies wrong ingress, routes, expired policy, production origins and policy mismatch',async()=>{
 const gate=gateFixture(),v=guardedFixture(gate);
 for(const req of [guardedRequest(signedLaunch(),{host:'wrong.example'}),guardedRequest(signedLaunch(),{'x-forwarded-host':'wrong.example'}),guardedRequest(signedLaunch(),{'x-vercel-forwarded-for':'not-ip'}),guardedRequest(signedLaunch(),{authorization:'Bearer fixture'}),guardedRequest(signedLaunch(),{},'/records'),guardedRequest(signedLaunch(),{},'/widget/summary?foo=1'),guardedRequest(signedLaunch(),{},'/widget/summary','GET')])a.equal((await v.dispatch(req)).status,403);
 a.equal(gate.events.length,0);a.throws(()=>createGuardedWidgetReview({...v.config,origin:'https://production.invalid'}));
 const expired=createGuardedWidgetReview({...v.config,clock:()=>multiFixture.expiresAt});a.equal((await expired(guardedRequest())).status,503);a.equal(gate.events.length,0);
 const bad=guardedFixture(gate,{authenticate:async()=>({...multiClaims(),policyDigest:'f'.repeat(64)})});a.equal((await bad.dispatch(guardedRequest())).status,403);a.equal(bad.loads,0);
});
const {createAssertionHttpReview}=require('../v074/assertion-http-review');
const {SESSION,BIND}=require('../../v073-passkey/http');
const {hash:sessionHash}=require('../v074/multi-contact-passkey-review');
const cookieBinding=Buffer.alloc(32,5).toString('base64url'),cookieSession=Buffer.alloc(32,6).toString('base64url');
function assertionFixture(overrides={}){
 const calls=[],revoked=[];
 const service={begin:async b=>{calls.push('begin');a.deepEqual(b,signedLaunch());return {binding:cookieBinding,options:{challenge:'fictional-challenge'}}},complete:async(b,launch,response)=>{calls.push('complete');a.equal(b,cookieBinding);a.deepEqual(launch,signedLaunch());a.equal(response.type,'public-key');return cookieSession}};
 const config={origin:reviewOrigin,policy:createPolicy(multiFixture),service,authenticate:async()=>multiClaims(),revoke:async d=>{revoked.push(d);return true},limit:async()=>true,clock:()=>3000,...overrides};
 const run=createAssertionHttpReview(config);
 const call=(path,body,headers={})=>run(guardedRequest(body,headers,path),'a'.repeat(64));
 return {calls,revoked,config,run,call};
}
test('assertion HTTP uses existing secure binding and session cookies without returning either token in JSON',async()=>{
 const z=assertionFixture(),start=await z.call('/passkey/start',signedLaunch());a.equal(start.status,200);a.deepEqual(await start.json(),{options:{challenge:'fictional-challenge'}});
 const binding=start.headers.getSetCookie();a.equal(binding.length,1);a.match(binding[0],new RegExp('^'+BIND+'='+cookieBinding+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60$'));
 const done=await z.call('/passkey/complete',{...signedLaunch(),response:{type:'public-key'}},{cookie:BIND+'='+cookieBinding});
 a.equal(done.status,200);a.deepEqual(await done.json(),{authenticated:true});a.equal(done.headers.get('cache-control'),'no-store');
 a.deepEqual(done.headers.getSetCookie(),[BIND+'=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0',SESSION+'='+cookieSession+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=899']);
 const out=await z.call('/logout',{}, {cookie:SESSION+'='+cookieSession});a.equal(out.status,200);a.deepEqual(z.revoked,[sessionHash(cookieSession)]);a.ok(out.headers.getSetCookie().every(c=>c.endsWith('Max-Age=0')));
});
test('assertion HTTP denies duplicate and invalid cookies, cross-origin, preexisting sessions and unsupported routes',async()=>{
 const z=assertionFixture(),body={...signedLaunch(),response:{type:'public-key'}};
 for(const [p,b,h] of [['/passkey/start',signedLaunch(),{cookie:SESSION+'='+cookieSession}],['/passkey/start',signedLaunch(),{cookie:BIND+'=invalid'}],['/passkey/complete',body,{}],['/passkey/complete',body,{cookie:BIND+'='+cookieBinding+'; '+BIND+'='+cookieBinding}],['/passkey/complete',body,{cookie:BIND+'='+cookieBinding+'; '+SESSION+'='+cookieSession}],['/passkey/start',signedLaunch(),{origin:'https://evil.example'}],['/passkey/start',signedLaunch(),{'sec-fetch-site':'cross-site'}],['/passkey/start',signedLaunch(),{authorization:'Bearer x'}],['/passkey/enroll/start',signedLaunch(),{}],['/records',{},{}]])a.equal((await z.call(p,b,h)).status,403);
 a.equal(z.calls.length,0);a.equal(z.revoked.length,0);
});
test('assertion HTTP expires binding and session with policy and revokes an issued token if post-issuance checks fail',async()=>{
 const wrong=assertionFixture({authenticate:async()=>({...multiClaims(),policyDigest:'f'.repeat(64)})});
 const result=await wrong.call('/passkey/complete',{...signedLaunch(),response:{type:'public-key'}},{cookie:BIND+'='+cookieBinding});a.equal(result.status,403);a.deepEqual(wrong.revoked,[sessionHash(cookieSession)]);a.equal(result.headers.getSetCookie().length,0);
 const short=assertionFixture({authenticate:async()=>({...multiClaims(),expiresAt:5500})});const ok=await short.call('/passkey/complete',{...signedLaunch(),response:{type:'public-key'}},{cookie:BIND+'='+cookieBinding});a.equal(ok.status,200);a.match(ok.headers.getSetCookie()[1],/Max-Age=2$/);
 const limited=assertionFixture({limit:async()=>false});a.equal((await limited.call('/passkey/start',signedLaunch())).status,429);
 const expired=assertionFixture({clock:()=>multiFixture.expiresAt});a.equal((await expired.call('/passkey/start',signedLaunch())).status,403);
});
test('held guard requires explicit assertion dependency and closed gate denies before challenge issuance',async()=>{
 const g=gateFixture(),v=guardedFixture(g),start=guardedRequest(signedLaunch(),{},'/passkey/start');a.equal((await v.dispatch(start)).status,403);a.equal(g.events.length,0);
 const z=assertionFixture(),closed=gateFixture({enabled:false,draining:true}),held=guardedFixture(closed);
 const run=createGuardedWidgetReview({...held.config,assertionDependencies:{service:z.config.service,revoke:z.config.revoke}});
 a.equal((await run(guardedRequest(signedLaunch(),{},'/passkey/start'))).status,503);a.equal(z.calls.length,0);
 const open=createGuardedWidgetReview({...v.config,assertionDependencies:{service:z.config.service,revoke:z.config.revoke}});
 const r=await open(guardedRequest(signedLaunch(),{},'/passkey/start'));a.equal(r.status,200);a.equal(r.headers.getSetCookie().length,1);a.deepEqual(z.calls,['begin']);
 a.equal((await open(guardedRequest(signedLaunch(),{},'/passkey/enroll/start'))).status,403);
});
const {parse:parsePopup,optionsForBrowser,serialize:serializeAssertion,createPopup}=require('../v074/widget-popup-review');
test('popup launch uses exact signed context and nonce, requires matching rpId and verified user',()=>{
 const launch=signedLaunch(),nonce=Buffer.alloc(32,1).toString('base64url');
 a.deepEqual(parsePopup(new URLSearchParams({...launch,nonce}).toString(),true),{launch,nonce});
 for(const raw of ['context=x&signature=y','context=x&context=x&signature='+launch.signature,new URLSearchParams({...launch,nonce,extra:'x'}).toString()])a.throws(()=>parsePopup(raw,true));
 const opts={challenge:nonce,rpId:'fixture.example',userVerification:'required',timeout:60000,allowCredentials:[{id:cookieBinding,type:'public-key'}]};
 a.deepEqual(optionsForBrowser(opts,'fixture.example').challenge,new Uint8Array(Buffer.alloc(32,1)));
 for(const changed of [{rpId:'wrong.example'},{userVerification:'preferred'},{allowCredentials:[]},{timeout:60001}])a.throws(()=>optionsForBrowser({...opts,...changed},'fixture.example'));
 const rawId=new Uint8Array(Buffer.alloc(32,5));
 a.deepEqual(serializeAssertion({type:'public-key',id:cookieBinding,rawId,response:{clientDataJSON:rawId,authenticatorData:rawId,signature:rawId,userHandle:null}}).response.userHandle,null);
 a.throws(()=>serializeAssertion({type:'public-key',id:'wrong',rawId,response:{}}));
});
function popupFixture({bad=false,framed=false}={}){
 const launch=signedLaunch(),nonce=Buffer.alloc(32,9).toString('base64url'),calls=[],messages=[];
 let closed=false,cleared=false;
 const rawId=new Uint8Array(Buffer.alloc(32,5)),credential={type:'public-key',id:cookieBinding,rawId,response:{clientDataJSON:rawId,authenticatorData:rawId,signature:rawId,userHandle:null}};
 const win={isSecureContext:true,location:{origin:reviewOrigin,protocol:'https:',hostname:'fixture.example',hash:'#'+new URLSearchParams({...launch,nonce}),pathname:'/widget/popup'},history:{replaceState(){cleared=true}},opener:{},navigator:{credentials:{get:async o=>{a.equal(o.publicKey.userVerification,'required');return credential}}},close(){closed=true}};win.top=framed?{}:win;
 const button={addEventListener(){},hidden:true,disabled:false},status={textContent:''};
 const send=async(u,o)=>{a.equal(o.credentials,'same-origin');a.equal(o.redirect,'error');a.equal(o.cache,'no-store');const p=new URL(u).pathname,b=JSON.parse(o.body);calls.push(p);
  if(p==='/logout')return Response.json({ok:true});
  if(p==='/passkey/start'){a.deepEqual(b,launch);return Response.json({options:{challenge:cookieBinding,rpId:'fixture.example',userVerification:'required',timeout:60000,allowCredentials:[{id:cookieBinding,type:'public-key'}]}})}
  if(p==='/passkey/complete'){a.equal(b.context,launch.context);a.equal(b.signature,launch.signature);a.equal(b.response.id,cookieBinding);return Response.json({authenticated:!bad})}
  if(p==='/widget/summary'){a.deepEqual(b,launch);return Response.json({expiresAt:5000,records:[summary]})}a.fail('unexpected route');
 };
 const api=createPopup({win,client:{relay:(w,n,result)=>{messages.push({n,result});return true}},summary:{sanitize},button,status,send,clock:()=>3000});
 return {api,calls,messages,button,status,get closed(){return closed},get cleared(){return cleared}};
}
test('top-level popup fresh assertion obtains summary and relays only sanitized projection once',async()=>{
 const p=popupFixture();a.equal(p.cleared,true);a.equal(await p.api.run(),true);a.deepEqual(p.calls,['/logout','/passkey/start','/passkey/complete','/widget/summary']);a.equal(p.closed,true);a.equal(p.messages.length,1);a.ok(!('private' in p.messages[0].result.records[0]));a.equal(await p.api.run(),false);a.equal(p.messages.length,1);
});
test('failed assertion does not request or relay deal details and nested popup is blocked',async()=>{
 const p=popupFixture({bad:true});a.equal(await p.api.run(),false);a.deepEqual(p.calls,['/logout','/passkey/start','/passkey/complete','/logout']);a.equal(p.messages.length,0);a.equal(p.closed,false);
 const f=popupFixture({framed:true});a.equal(f.api,null);a.equal(f.calls.length,0);
});
const {createWidgetPagesReview,pageMarkup,pageCsp,clientBundle}=require('../v074/widget-pages-review');
function pageRequest(path,headers={}){
 return new Request(reviewOrigin+path,{method:'GET',headers:{host:'fixture.example','x-forwarded-host':'fixture.example','x-forwarded-proto':'https','x-vercel-forwarded-for':'192.0.2.1','sec-fetch-site':'same-origin','sec-fetch-dest':'document',...headers}});
}
const embeddedPath='/embedded?'+new URLSearchParams(signedLaunch());
test('held widget pages serve only signed reviewed iframe, exact popup and fixed bundle with strict security headers',async()=>{
 const p=providerFixture(),v=createWidgetPagesReview({input:multiFixture,origin:reviewOrigin,frameOrigin:'https://fub.example',verifyContext:p.verifyContext,limit:async()=>true,clock:()=>3000});
 const page=await v(pageRequest(embeddedPath,{'sec-fetch-site':'cross-site','sec-fetch-dest':'iframe'}),'a'.repeat(64));
 a.equal(page.status,200);a.equal(page.headers.get('cache-control'),'no-store');a.match(page.headers.get('content-security-policy'),/frame-ancestors https:\/\/fub\.example/);a.match(page.headers.get('content-security-policy'),/style-src 'sha256-/);a.ok(!page.headers.get('content-security-policy').includes('unsafe-inline'));
 const html=await page.text();a.equal(html,pageMarkup('embedded'));a.ok(!html.includes(signedLaunch().context));a.ok(!html.includes(signedLaunch().signature));a.match(html,/src="\/widget\/client\.js"/);
 const popup=await v(pageRequest('/widget/popup'),'a'.repeat(64));a.equal(popup.status,200);a.match(popup.headers.get('content-security-policy'),/frame-ancestors 'none'/);a.equal(await popup.text(),pageMarkup('popup'));
 const script=await v(pageRequest('/widget/client.js',{'sec-fetch-dest':'script'}),'a'.repeat(64));a.equal(script.status,200);a.match(script.headers.get('content-type'),/application\/javascript/);a.equal(await script.text(),clientBundle());a.equal(p.calls.length,0);
});
test('held pages reject unsigned/sample/duplicate context, wrong destinations, range, query and arbitrary assets',async()=>{
 const p=providerFixture(),v=createWidgetPagesReview({input:multiFixture,origin:reviewOrigin,frameOrigin:'https://fub.example',verifyContext:p.verifyContext,limit:async()=>true,clock:()=>3000});
 const frame={'sec-fetch-site':'cross-site','sec-fetch-dest':'iframe'};
 const sample='/embedded?'+new URLSearchParams(signedLaunch({...signed,example:true}));
 for(const req of [pageRequest('/embedded',frame),pageRequest(embeddedPath+'&context=x',frame),pageRequest(sample,frame),pageRequest(embeddedPath),pageRequest('/widget/popup',frame),pageRequest('/widget/client.js'),pageRequest('/widget/client.js?x=1',{'sec-fetch-dest':'script'}),pageRequest('/widget/client.js',{'sec-fetch-dest':'script',range:'bytes=0-1'}),pageRequest('/widget/../v074/secret.js'),pageRequest('/widget/popup',{authorization:'Bearer fixture'})])a.equal((await v(req,'a'.repeat(64))).status,403);
 a.equal(p.calls.length,0);
 const limited=createWidgetPagesReview({input:multiFixture,origin:reviewOrigin,frameOrigin:'https://fub.example',verifyContext:p.verifyContext,limit:async()=>false,clock:()=>3000});a.equal((await limited(pageRequest(embeddedPath,frame),'a'.repeat(64))).status,429);
});
test('existing admission guard controls page visibility and does not permit an enrollment or arbitrary GET mount',async()=>{
 const z=assertionFixture(),g=gateFixture(),v=guardedFixture(g),aDeps={service:z.config.service,revoke:z.config.revoke};
 a.throws(()=>createGuardedWidgetReview({...v.config,pagesEnabled:true}));
 a.equal((await v.dispatch(pageRequest(embeddedPath,{'sec-fetch-site':'cross-site','sec-fetch-dest':'iframe'}))).status,403);
 const open=createGuardedWidgetReview({...v.config,assertionDependencies:aDeps,pagesEnabled:true});
 a.equal((await open(pageRequest(embeddedPath,{'sec-fetch-site':'cross-site','sec-fetch-dest':'iframe'}))).status,200);
 a.equal((await open(pageRequest('/widget/client.js',{'sec-fetch-dest':'script'}))).status,200);
 a.equal((await open(pageRequest('/passkey/enroll/start'))).status,403);
 const closed=gateFixture({enabled:false,draining:true}),held=guardedFixture(closed),run=createGuardedWidgetReview({...held.config,assertionDependencies:aDeps,pagesEnabled:true});
 a.equal((await run(pageRequest(embeddedPath,{'sec-fetch-site':'cross-site','sec-fetch-dest':'iframe'}))).status,503);a.equal(held.provider.calls.length,0);a.equal(z.calls.length,0);
});
const {createEnrollmentHttpReview}=require('../v074/enrollment-http-review');
test('held enrollment admits only exact POST paths with closed and drained gate, never business or activation paths',async()=>{
 let calls=0;const body={...signedLaunch(),cap:Buffer.alloc(32,1).toString('base64url')};
 const g=gateFixture({enabled:false,draining:false});
 const config={input:multiFixture,origin:reviewOrigin,rateKey:Buffer.alloc(32,3),pool:g.pool,clock:()=>3000,limit:async()=>true,service:{begin:async()=>{calls++;return {challenge:body.cap,unexpected:'private'}},register:async()=>{calls++;return {challenge:body.cap}},possess:async()=>{calls++;return {pending:true,fingerprint:'a'.repeat(64)}}}};
 const run=createEnrollmentHttpReview(config);
 for(const path of ['/embedded','/widget/summary','/passkey/start','/enrollment/activate','/enrollment/start?cap=fake'])a.equal((await run(guardedRequest(body,{},path))).status,403);
 for(const h of [{cookie:'x=y'},{authorization:'Bearer fake'},{origin:'https://evil.example'},{'sec-fetch-site':'cross-site'}])a.equal((await run(guardedRequest(body,h,'/enrollment/start'))).status,403);
 a.equal(calls,0);
 const r=await run(guardedRequest(body,{},'/enrollment/start'));a.equal(r.status,200);a.equal(r.headers.get('set-cookie'),null);a.deepEqual(await r.json(),{options:{challenge:body.cap}});a.equal(calls,1);
 const q=await run(guardedRequest({...body,response:{}},{},'/enrollment/possess'));a.equal(q.status,200);a.deepEqual(await q.json(),{pending:true,fingerprint:'a'.repeat(64)});a.equal(calls,2);
 for(const state of [{enabled:true},{enabled:false,draining:true},{enabled:false,lock:false},{enabled:false,slots:false}]){
  const held=gateFixture(state),v=createEnrollmentHttpReview({...config,pool:held.pool});a.equal((await v(guardedRequest(body,{},'/enrollment/start'))).status,503);
 }
 a.equal(calls,2);
 const limited=createEnrollmentHttpReview({...config,limit:async()=>false});a.equal((await limited(guardedRequest(body,{},'/enrollment/start'))).status,429);
 const expired=createEnrollmentHttpReview({...config,clock:()=>1000000});a.equal((await expired(guardedRequest(body,{},'/enrollment/start'))).status,503);
 a.throws(()=>createEnrollmentHttpReview({...config,origin:'https://real.invalid'}));
 a.equal(calls,2);
});
const {markup:enrollmentMarkup,csp:enrollmentCsp,bundle:enrollmentBundle}=require('../v074/enrollment-pages-review');
const enrollmentClient=require('../v074/enrollment-client-review');
test('enrollment-only pages mount behind closed drained gate and signed FUB contact, with no session or record UI',async()=>{
 const g=gateFixture({enabled:false,draining:false}),p=providerFixture();
 const cfg={input:multiFixture,origin:reviewOrigin,frameOrigin:'https://fub.example',rateKey:Buffer.alloc(32,3),pool:g.pool,clock:()=>3000,limit:async()=>true,service:{begin:async()=>a.fail('no enrollment on GET'),register:async()=>a.fail('no enrollment on GET'),possess:async()=>a.fail('no enrollment on GET')},verifyContext:p.verifyContext,pagesEnabled:true};
 const run=createEnrollmentHttpReview(cfg),frame={'sec-fetch-site':'cross-site','sec-fetch-dest':'iframe'};
 const page=await run(pageRequest(embeddedPath,frame));a.equal(page.status,200);a.equal(await page.text(),enrollmentMarkup('embedded'));a.match(page.headers.get('content-security-policy'),/frame-ancestors https:\/\/fub\.example/);
 const popup=await run(pageRequest('/enrollment/popup'));a.equal(popup.status,200);a.equal(await popup.text(),enrollmentMarkup('popup'));a.match(popup.headers.get('content-security-policy'),/frame-ancestors 'none'/);a.equal(popup.headers.get('set-cookie'),null);
 const js=await run(pageRequest('/enrollment/client.js',{'sec-fetch-dest':'script'}));a.equal(js.status,200);a.equal(await js.text(),enrollmentBundle());
 for(const req of [pageRequest('/embedded',frame),pageRequest(embeddedPath+'&cap='+'a'.repeat(43),frame),pageRequest('/embedded?'+new URLSearchParams(signedLaunch({...signed,example:true})),frame),pageRequest('/enrollment/popup',frame),pageRequest('/enrollment/popup?cap=fake'),pageRequest('/workspace'),pageRequest('/widget/client.js'),pageRequest('/enrollment/activate'),pageRequest('/enrollment/client.js',{'sec-fetch-dest':'script',range:'bytes=0-1'})])a.equal((await run(req)).status,403);
 for(const state of [{enabled:true},{enabled:false,draining:true},{enabled:false,slots:false}]){
  const held=createEnrollmentHttpReview({...cfg,pool:gateFixture(state).pool});a.equal((await held(pageRequest(embeddedPath,frame))).status,503);
 }
 a.equal((await createEnrollmentHttpReview({...cfg,pagesEnabled:false})(pageRequest(embeddedPath,frame))).status,403);
 a.ok(!enrollmentMarkup('embedded').includes('id="result"'));a.match(enrollmentMarkup('popup'),/type="password"/);a.ok(!enrollmentCsp('popup','https://fub.example').includes('unsafe-inline'));
});
test('enrollment client pins RP, resident key, UV, algorithm and new credential possession; refuses capability in signed launch',()=>{
 const t=Buffer.alloc(32,7).toString('base64url'),id=Buffer.alloc(32,8).toString('base64url');
 const o={rp:{id:'fixture.example',name:'Fictional'},user:{id:t,name:'fixture',displayName:'fixture'},challenge:t,attestation:'none',authenticatorSelection:{residentKey:'required',userVerification:'required'},pubKeyCredParams:[{alg:-7,type:'public-key'}],timeout:60000,excludeCredentials:[]};
 a.equal(enrollmentClient.registration(o,'fixture.example').challenge.length,32);a.throws(()=>enrollmentClient.registration(o,'wrong.example'));a.throws(()=>enrollmentClient.registration({...o,authenticatorSelection:{residentKey:'preferred',userVerification:'required'}},'fixture.example'));a.throws(()=>enrollmentClient.registration({...o,pubKeyCredParams:[{alg:-257,type:'public-key'}]},'fixture.example'));
 const get={challenge:t,rpId:'fixture.example',userVerification:'required',timeout:60000,allowCredentials:[{id,type:'public-key'}]};a.equal(enrollmentClient.possession(get,'fixture.example',id).allowCredentials[0].id.length,32);a.throws(()=>enrollmentClient.possession(get,'fixture.example',t));a.throws(()=>enrollmentClient.possession({...get,userVerification:'preferred'},'fixture.example',id));
 const launch=new URLSearchParams(signedLaunch()).toString();a.deepEqual(enrollmentClient.parse(launch),signedLaunch());a.throws(()=>enrollmentClient.parse(launch+'&cap='+t));
});
