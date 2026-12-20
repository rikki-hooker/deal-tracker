// Offline review packet verification. Does not deploy, spend, enable, or contact a provider.
// The trusted policy and reviewer public keys must be supplied out of band by the owner.
const {createPublicKey,createHash,verify}=require('node:crypto');
const roles=['owner','independent-security','database','operator'];
const evidenceNames=['repository-controls','credential-remediation','provider-contract','budget-quote','database-plan','incident-plan','isolated-acceptance'];
const hex=(x,n)=>typeof x==='string'&&new RegExp('^[a-f0-9]{'+n+'}$').test(x);
const obj=(x,keys)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&JSON.stringify(Object.keys(x).sort())===JSON.stringify([...keys].sort());
const id=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/.test(x);
const fields=['schema','repo','commit','configDigest','environment','mode','provider','budgetCents','nonce','issuedAt','expiresAt','evidence'];
function canonical(p,role,reviewer){
 return Buffer.from(JSON.stringify(['tracker-staging-review-v1',role,reviewer,...fields.slice(0,-1).map(k=>p[k]),...evidenceNames.map(k=>[k,p.evidence[k]])]),'utf8')
}
function inspectPacket(packet,policy,{now=Date.now()}={}){
 const rejected=()=>({valid:false,disposition:'hold'});
 try{
 if(!Number.isSafeInteger(now)||!obj(packet,['manifest','approvals'])||!obj(policy,['repo','commit','configDigest','provider','budgetCents','reviewers','evidence'])||!obj(policy.reviewers,roles)||!obj(policy.evidence,evidenceNames))return rejected();
 const p=packet.manifest;if(!obj(p,fields)||!obj(p.evidence,evidenceNames)||p.schema!==1||p.repo!=='rikki-hooker/Deal-Tracker'||p.repo!==policy.repo||!hex(p.commit,40)||p.commit!==policy.commit||!hex(p.configDigest,64)||p.configDigest!==policy.configDigest||p.environment!=='fictional-staging'||p.mode!=='dark'||p.provider!=='render'||p.provider!==policy.provider||!Number.isSafeInteger(p.budgetCents)||p.budgetCents<=0||p.budgetCents!==policy.budgetCents||!hex(p.nonce,32))return rejected();
 if(!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt>now||p.expiresAt<=now||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>86400000)return rejected();
 if(evidenceNames.some(k=>!hex(p.evidence[k],64)||p.evidence[k]!==policy.evidence[k]))return rejected();
 if(!Array.isArray(packet.approvals)||packet.approvals.length!==roles.length)return rejected();
 const seenIds=new Set(),seenKeys=new Set(),seenRoles=new Set();
 for(const a of packet.approvals){
  if(!obj(a,['role','reviewer','signature'])||!roles.includes(a.role)||seenRoles.has(a.role)||!id(a.reviewer)||seenIds.has(a.reviewer))return rejected();
  const r=policy.reviewers[a.role];if(!obj(r,['id','publicKey'])||r.id!==a.reviewer||typeof r.publicKey!=='string'||r.publicKey.length>2048)return rejected();
  const key=createPublicKey(r.publicKey);if(key.asymmetricKeyType!=='ed25519')return rejected();
  const fp=createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');if(seenKeys.has(fp))return rejected();
  if(typeof a.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(a.signature))return rejected();
  const sig=Buffer.from(a.signature,'base64url');if(sig.length!==64||sig.toString('base64url')!==a.signature||!verify(null,canonical(p,a.role,a.reviewer),key,sig))return rejected();
  seenRoles.add(a.role);seenIds.add(a.reviewer);seenKeys.add(fp);
 }
 return {valid:true,disposition:'review-packet-verified',approvals:roles.length}; // not a deployment permission
 }catch{return rejected()}
}
module.exports={inspectPacket,canonical,roles,evidenceNames};
