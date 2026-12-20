const assert=require('node:assert/strict'),crypto=require('node:crypto'),{inspectPacket,canonical,roles,evidenceNames}=require('./approval');
const now=1700000000000;
const digest=s=>crypto.createHash('sha256').update(s).digest('hex');
const keys=Object.fromEntries(roles.map(role=>[role,crypto.generateKeyPairSync('ed25519')]));
const evidence=Object.fromEntries(evidenceNames.map(k=>[k,digest('fictional-'+k)]));
const manifest={schema:1,repo:'rikki-hooker/Deal-Tracker',commit:'a'.repeat(40),configDigest:digest('fictional-config'),environment:'fictional-staging',mode:'dark',provider:'render',budgetCents:7500,nonce:crypto.randomBytes(16).toString('hex'),issuedAt:now-1000,expiresAt:now+1000,evidence};
const policy={repo:manifest.repo,commit:manifest.commit,configDigest:manifest.configDigest,provider:manifest.provider,budgetCents:manifest.budgetCents,evidence:{...evidence},reviewers:Object.fromEntries(roles.map(r=>[r,{id:'fixture-'+r,publicKey:keys[r].publicKey.export({type:'spki',format:'pem'})}]))};
const sign=(m,p=policy,ks=keys)=>roles.map(role=>({role,reviewer:p.reviewers[role].id,signature:crypto.sign(null,canonical(m,role,p.reviewers[role].id),ks[role].privateKey).toString('base64url')}));
const packet={manifest,approvals:sign(manifest)};
assert.deepEqual(inspectPacket(packet,policy,{now}),{valid:true,disposition:'review-packet-verified',approvals:4});
const deny=(p=packet,t=policy,at=now)=>assert.deepEqual(inspectPacket(p,t,{now:at}),{valid:false,disposition:'hold'});
for(const change of [{commit:'b'.repeat(40)},{configDigest:digest('other')},{mode:'live'},{environment:'production'},{provider:'other'},{budgetCents:7501},{expiresAt:now-1},{issuedAt:now+1},{expiresAt:now+86400001},{evidence:{...evidence,'repository-controls':digest('tamper')}},{nonce:'b'.repeat(32)},{extra:true}]){
 const m={...manifest,...change};deny({manifest:m,approvals:packet.approvals});
}
const resigned={...manifest,mode:'live'};deny({manifest:resigned,approvals:sign(resigned)});
deny({...packet,approvals:packet.approvals.slice(1)});deny({...packet,approvals:[...packet.approvals.slice(0,3),packet.approvals[0]]});deny(packet,policy,manifest.expiresAt);
const duplicate={...policy,reviewers:{...policy.reviewers,operator:{...policy.reviewers.operator,publicKey:policy.reviewers.owner.publicKey}}};deny({manifest,approvals:sign(manifest,duplicate,{...keys,operator:keys.owner})},duplicate);
const duplicateId={...policy,reviewers:{...policy.reviewers,operator:{...policy.reviewers.operator,id:policy.reviewers.owner.id}}};deny({manifest,approvals:sign(manifest,duplicateId)},duplicateId);
deny(packet,{...policy,commit:'b'.repeat(40)});
deny({...packet,approvals:packet.approvals.map((a,i)=>i? a:{...a,signature:'A'.repeat(86)})});
console.log('V0.5.3 offline independent approval packet: signed scope, evidence, exact commit, budget, identity/key separation, expiry and tamper rejection passed');
