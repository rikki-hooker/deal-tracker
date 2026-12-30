// Restricted passkey candidate; activation remains null. OAuth rollback branch untouched.
import preview from './preview.js';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const declared=require('./activation.json');
const review=require('./review-pin.cjs').mountReview(declared,process.env.VERCEL_GIT_COMMIT_REF,Date.now());
// Fixed labels only; no env values, headers, signed context or other data.
if(declared?.scope==='single-fictional-hosted-passkey-enrollment-only')try{console.info(review===null?(process.env.VERCEL_GIT_COMMIT_REF!==declared.branch?'V073_ENROLLMENT_MOUNT_HOLD_BRANCH':'V073_ENROLLMENT_MOUNT_HOLD_PIN_OR_WINDOW'):'V073_ENROLLMENT_MOUNT_PASS')}catch{}
const neon=require('../v072/neon-runtime');
const deps={
 options:neon.options,approvedPasswordFormat:neon.approvedPasswordFormat,createPools:neon.createPools,
 probe:require('../v072/privileges').probe,
 guardedCloud:require('../v072/admission').guardedCloud,
 candidate:require('../v049/vercel-adapter').candidate,
 distributed:require('../v045/repository').distributed,
 verify:require('../lib/pilot').verify,
 bootstrap:require('../v045/auth').bootstrap,
 vault:require('../v046/vault').vault,
 scopedStorage:require('../v070/pilot').scopedStorage,
 endpoints:require('../v046/endpoints').endpoints,
 fields:require('../demo-data.json').fields,
 webauthn:()=>require('@simplewebauthn/server')
};
export default {fetch:preview.createPreview({review,env:()=>process.env,Pool:()=>require('pg').Pool,send:(u,r)=>fetch(u,r),deps})};
