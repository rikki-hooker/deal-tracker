// V0.7.3 restricted preview entry. The tracked approval remains null;
// no environment flag may enable it. No provider work before reviewed approval.
import preview from '../v073/preview.js';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const review=require('../v073/activation.json');
const handler=preview.createPreviewHandler({review,env:()=>process.env,Pool:()=>require('pg').Pool,send:(u,r)=>fetch(u,r)});
export default {fetch:handler};
