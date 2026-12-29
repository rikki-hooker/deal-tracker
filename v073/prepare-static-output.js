'use strict';
// Vercel serves existing static files before rewrites. Publish an empty static
// output, never the repository root (including the historical fictional demo).
// The serverless tracker remains the only application entrypoint.
const fs=require('node:fs');
const output='vercel-preview-static';
fs.mkdirSync(output,{recursive:true});
if(!fs.lstatSync(output).isDirectory()||fs.readdirSync(output).length!==0){
 throw Error('Preview static output must be an empty real directory');
}
