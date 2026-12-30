'use strict';
// Proposed presentation policy. No runtime storage or FUB mutation handler is constructed.
const SCOPE='single-fictional-hosted-passkey-presentation-only';
const GET=new Set(['/embedded','/launch','/launch.js','/pilot.css','/embed.js','/workspace','/pilot.js','/session/ready','/records']);
const POST=new Set(['/logout','/passkey/start','/passkey/complete']);
function permits(req){
 const u=new URL(req.url);
 if(req.method==='GET'&&GET.has(u.pathname)){
  if(u.pathname==='/embedded')return [...u.searchParams.keys()].sort().join(',')==='context,signature'&&!!u.searchParams.get('context')&&!!u.searchParams.get('signature');
  return !u.search;
 }
 return req.method==='POST'&&POST.has(u.pathname)&&!u.search;
}
function route(auth,pilot,fixtures){
 if(!Array.isArray(fixtures?.fields)||fixtures.fields.length!==64)throw Error('Configuration');
 const fixture=fixtures.records.find(r=>r.key==='demo-1');
 if(!fixture||fixture.values.length!==64||fixture.values[0]!=='101 Example Street (fictional)'||fixture.values[1]!=='Demo Client 1')throw Error('Configuration');
 return async ({method,path,headers})=>{
  if(method!=='GET'||path!=='/records')return {status:403,data:{error:'Unavailable'}};
  const t=headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
  const c=t&&await auth.authenticate(t);
  if(!c||!['accountId','userId','personId'].every(k=>c[k]===pilot[k]))return {status:401,data:{error:'Unavailable'}};
  // Only the existing expressly fictional fixture is sent, never DB records or FUB contact data.
  return {status:200,data:{presentationOnly:true,records:[{id:pilot.dealId,revision:0,values:[...fixture.values]}]}};
 };
}
module.exports={SCOPE,permits,route};
