'use strict';
// Exact approval pins. No enrollment-only fingerprint has been authorized.
// The two earlier approved records remain byte-for-byte pinned, with scope and duration.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const BRANCH='v0.7.3-passkey-preparation';
const ORIGINAL='single-fictional-hosted-passkey-preview';
const ENROLLMENT='single-fictional-hosted-passkey-enrollment-only';
const PRESENTATION='single-fictional-hosted-passkey-presentation-only';
const approved=new Map([
 ['15d32f3ef95c9564fb5077cddc33252044dda87d7dc1ac5341e2ae6ab2f5a9b3',[PRESENTATION,false,18353028]],
 ['9fa08840fe0b37ac7856148f91bcebcecb464a94f32ee43b191e8639abbeec84',[ORIGINAL,false,21600000]],
 ['856abf6fcce65df363b703db29206e579e12ef5b40ab05b6c187ebfef5bcfc8b',[ORIGINAL,true,21600000]],
 ['eb300195952ec4340204a3976ae14d3b041940ee81b3a504e5f663d4ff839cf4',[ENROLLMENT,true,21600000]]
]);
function validateExactReview(bytes,branch,now=Date.now()){
 assert.ok(Buffer.isBuffer(bytes));
 const review=JSON.parse(bytes.toString('utf8'));
 if(review===null)return null;
 const digest=crypto.createHash('sha256').update(bytes).digest('hex');
 assert.ok(approved.has(digest),'Unapproved review fingerprint');
 const [scope,enrollmentAllowed,duration]=approved.get(digest);
 assert.equal(branch,BRANCH);
 assert.equal(review.schema,1);
 assert.equal(review.branch,BRANCH);
 assert.equal(review.scope,scope);
 assert.equal(review.connectionBudget,30);
 assert.equal(review.enrollmentAllowed,enrollmentAllowed);
 assert.ok(Number.isSafeInteger(review.issuedAt)&&Number.isSafeInteger(review.expiresAt)&&Number.isSafeInteger(now));
 assert.equal(review.expiresAt-review.issuedAt,duration);
 assert.ok(duration>0&&duration<=21600000);
 assert.ok(review.issuedAt<=now&&now<review.expiresAt);
 if(scope===PRESENTATION)assert.equal(enrollmentAllowed,false);
 if(scope===ENROLLMENT||scope===PRESENTATION){
  if(scope===ENROLLMENT)assert.equal(enrollmentAllowed,true);
  // Runtime validates the canonical serialization; CI also validates exact tracked bytes.
  assert.ok(bytes.equals(Buffer.from(JSON.stringify(review,null,2)+'\n')));
 }
 return review;
}
// Leave the original runtime review path unchanged. Never mount a new mode merely
// because a structurally valid JSON review was supplied. No provider/env/DB lookup.
function mountReview(review,branch,now=Date.now()){
 if(![ENROLLMENT,PRESENTATION].includes(review?.scope))return review;
 try{
  return validateExactReview(Buffer.from(JSON.stringify(review,null,2)+'\n'),branch,now);
 }catch{return null}
}
module.exports={validateExactReview,mountReview};
