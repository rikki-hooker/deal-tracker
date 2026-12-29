// V0.7.0 isolated composition. No environment-backed transport or public endpoint.
const fs=require('node:fs'),path=require('node:path');
const {verify}=require('../lib/pilot'),{fields}=require('../demo-data.json');
const {browserSession}=require('../v049/browser-session'),{readinessCandidate}=require('../v050/candidate'),{createStorage}=require('../v043/storage');
const {applicable}=require('../engine');
const positive=n=>Number.isSafeInteger(n)&&n>0;
const deny=()=>{throw Error('Denied')};
const protectedFields=new Set(fields.filter(f=>f.section==='Details').map(f=>f.id));
function boundedScope({pilot,credentials,transport,system,systemKey}){
 if(!pilot||!['accountId','userId','personId','dealId'].every(k=>positive(pilot[k]))||
    typeof credentials?.access!=='function'||typeof transport!=='function'||!system||!systemKey)throw Error('Configuration');
 const member=async c=>!!c&&['accountId','userId','personId'].every(k=>c[k]===pilot[k]);
 async function ids(c){
  if(!await member(c))return deny();
  const token=await credentials.access(c.accountId,c.userId);if(!token)return deny();
  const u=new URL('https://api.followupboss.com/v1/deals');u.searchParams.set('personId',String(c.personId));
  const r=await transport(u.href,{method:'GET',redirect:'error',headers:{Authorization:'Bearer '+token,'X-System':system,'X-System-Key':systemKey,Accept:'application/json'},signal:AbortSignal.timeout(8000)});
  if(!r?.ok)throw Error('Unavailable');
  const b=await r.json();if(!Array.isArray(b?.deals)||b.deals.length>100||b._metadata?.next)throw Error('Unavailable');
  return b.deals.filter(d=>d?.id===pilot.dealId).length===1?[pilot.dealId]:[];
 }
 return {member,ids,async permit(c,id){if(id!==pilot.dealId||!(await ids(c)).includes(id))return deny();}};
}
function scopedStorage(runtime,authenticate,scope){
 const storage=createStorage(runtime,authenticate);
 async function permit(t,id){const c=await authenticate(t);if(!c)return deny();await scope.permit(c,id)}
 return {
  async read(t,id){await permit(t,id);return storage.read(t,id)},
  async history(t,id){await permit(t,id);return storage.history(t,id)},
  async save(t,id,revision,fieldId,value){
   const index=fields.findIndex(f=>f.id===fieldId);if(index<0||protectedFields.has(fieldId))return deny();
   await permit(t,id);const current=await storage.read(t,id);
   if(current.revision!==revision)throw Error('Conflict');
   if(!applicable(index,current.values))return deny();
   return storage.save(t,id,revision,fieldId,value);
  }
 };
}
const baseHeaders={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Permissions-Policy':'camera=(), microphone=(), geolocation=()'};
const assets={'/pilot.js':[['engine.js','v068/workflow.js','v070/interface.js'],'application/javascript'],'/workspace':['v070/interface.html','text/html; charset=utf-8'],'/pilot.css':['v068/interface.css','text/css'],'/launch':['v070/launch.html','text/html; charset=utf-8'],'/launch.js':['v070/launch.js','application/javascript'],'/embed.js':['v070/embed.js','application/javascript']};
function page(file,type,frame='none'){
 const body=(Array.isArray(file)?file:[file]).map(f=>fs.readFileSync(path.join(__dirname,'..',f),'utf8')).join('\n;\n');
 return new Response(body,{headers:{...baseHeaders,'Content-Type':type,'Content-Security-Policy':"default-src 'none'; script-src 'self'"+(frame==='none'?'':' https://eia.followupboss.com')+"; style-src 'self'; connect-src 'self'; frame-ancestors "+(frame==='none'?"'none'":frame)+"; base-uri 'none'; form-action 'none'; object-src 'none'"}});
}
// Shared route construction does not mount an endpoint or grant ingress authority.
function buildBrowser({origin,frameOrigin,pilot,credentials,transport,system,systemKey,secret,authFactory,authPool,runtimePool,launchVault,repo,clock=Date.now}){
 const scope=boundedScope({pilot,credentials,transport,system,systemKey});
 const session=browserSession({origin,pool:authPool,launchVault,authFactory:states=>authFactory(states,scope.member),storageFactory:auth=>scopedStorage(runtimePool,auth,scope),ids:scope.ids,repo,fields,clock});
 const browser=async(req,key)=>{
  const u=new URL(req.url);const error=(status)=>Response.json({error:'Denied'},{status,headers:baseHeaders});
  if(u.pathname==='/embedded'){
   if(req.method!=='GET'||u.search.length>12000||[...u.searchParams.keys()].sort().join(',')!=='context,signature')return error(403);
   const c=verify(u.searchParams.get('context'),u.searchParams.get('signature'),secret);
   if(!c||c.context!=='person'||'example'in c||'debugState'in c||!await scope.member({accountId:c.account?.id,userId:c.user?.id,personId:c.person?.id}))return error(403);
   return page('v070/embed.html','text/html; charset=utf-8',frameOrigin);
  }
  if(Object.hasOwn(assets,u.pathname)){
   if(req.method!=='GET'||u.search)return error(403);
   return page(...assets[u.pathname]);
  }
  if(u.pathname==='/session/ready'){
   const result=await session(req,key);if(result.status!==200)return result;
   return new Response(null,{status:303,headers:{...baseHeaders,Location:'/workspace'}});
  }
  return session(req,key);
 };
 return browser;
}
function compose(options){
 const {mode,origin,frameOrigin,rateKey,gatePool,authPool,runtimePool,verifiedIngress=false,enabled=false}=options;
 if(mode!=='isolated-fixture'||process.env.GITHUB_ACTIONS!=='true'||new URL(origin).hostname!=='127.0.0.1'||new URL(origin).protocol!=='https:'||new URL(frameOrigin).origin!==frameOrigin||new URL(frameOrigin).protocol!=='https:'||new URL(frameOrigin).hostname!=='localhost')throw Error('Fixture only');
 const browser=buildBrowser(options);
 return readinessCandidate({origin,frameOrigin,rateKey,browser,gatePool,authPool,runtimePool,maxActive:2,enabled,verifiedIngress});
}
module.exports={boundedScope,scopedStorage,buildBrowser,compose};
