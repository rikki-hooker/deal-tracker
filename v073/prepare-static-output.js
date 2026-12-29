'use strict';
// Vercel requires a nonempty output directory and serves static files before
// rewrites. Publish only a fixed, non-sensitive placeholder, never repo files.
// vercel.json redirects the placeholder URL to the guarded tracker endpoint.
const fs=require('node:fs'),path=require('node:path');
const output='vercel-preview-static',name='tracker-build-placeholder.txt',contents='Unavailable\n';
fs.mkdirSync(output,{recursive:true});
if(!fs.lstatSync(output).isDirectory())throw Error('Preview static output must be a real directory');
const file=path.join(output,name);
if(fs.readdirSync(output).length===0)fs.writeFileSync(file,contents,{flag:'wx'});
const entries=fs.readdirSync(output);
if(entries.length!==1||entries[0]!==name||!fs.lstatSync(file).isFile()||fs.readFileSync(file,'utf8')!==contents){
 throw Error('Preview static output must contain only the fixed placeholder');
}
