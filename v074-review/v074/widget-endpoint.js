'use strict';
const {readWidget}=require('./widget-summary');
// Held adapter to be mounted ONLY inside the existing verified admission boundary.
// There is no deployment, route registration, credential handling, or network call here.
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"};
const failure=(status=403)=>Response.json({error:'Unavailable'},{status,headers});
function createWidgetEndpoint({origin,authenticate,verifyContext,permittedDeals,loadRecord,confirmRecordAccess,project,limit,readSession,clock=Date.now}){
 const u=new URL(origin);if(u.origin!==origin||u.protocol!=='https:')throw Error('Invalid configuration');
 for(const f of [authenticate,verifyContext,permittedDeals,loadRecord,confirmRecordAccess,project,limit,readSession])if(typeof f!=='function')throw Error('Invalid configuration');
 return async function widgetEndpoint(req,rateKey){
  try{
   const url=new URL(req.url);if(url.origin!==origin||url.pathname!=='/widget/summary'||url.search||req.method!=='POST'||req.headers.has('authorization')||req.headers.get('origin')!==origin||req.headers.get('sec-fetch-site')!=='same-origin'||req.headers.get('content-type')!=='application/json'||req.headers.get('x-tracker-request')!=='1'||typeof rateKey!=='string'||!/^[a-f0-9]{64}$/.test(rateKey))return failure();
   const declared=req.headers.get('content-length');if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>12000))return failure(413);
   if(!await limit('widget:'+rateKey,30)||!await limit('widget:scope',60))return failure(429);
   const session=readSession(req);if(!session)return failure(401);
   const stream=req.body?.getReader();if(!stream)return failure(400);
   let bytes=0,chunks=[];try{for(;;){const {done,value}=await stream.read();if(done)break;bytes+=value.byteLength;if(bytes>12000){await stream.cancel();return failure(413)}chunks.push(Buffer.from(value));}}finally{stream.releaseLock()}
   const context=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
   if(!context||Object.keys(context).sort().join(',')!=='context,signature'||typeof context.context!=='string'||typeof context.signature!=='string'||!context.context||!context.signature)return failure(400);
   const summary=await readWidget({session,context,authenticate,verifyContext,permittedDeals,loadRecord,confirmRecordAccess,project,clock});
   return Response.json(summary,{headers});
  }catch{return failure()}
 };
}
module.exports={createWidgetEndpoint};
