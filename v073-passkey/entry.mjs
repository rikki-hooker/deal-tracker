// Restricted passkey candidate; activation remains null. OAuth rollback branch untouched.
import preview from './preview.js';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const review=require('./review-pin.cjs').mountReview(require('./activation.json'),process.env.VERCEL_GIT_COMMIT_REF,Date.now());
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
